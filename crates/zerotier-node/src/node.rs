// Main node engine.
///
/// The Node is transport-agnostic: it processes received packets and returns
/// a list of actions (send packets, WHOIS requests) for the transport layer
/// to execute. This design enables WASM compatibility since the node never
/// directly performs I/O.
extern crate alloc;

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use zerotier_crypto::aes_gmac_siv;
use zerotier_crypto::identity::Identity;
use zerotier_crypto::salsa;
use zerotier_protocol::constants::*;
use zerotier_protocol::fragment::{fragment_packet, ReassemblyBuffer};
use zerotier_protocol::inet_address::InetAddress;
use zerotier_protocol::verb::Verb;
use zerotier_protocol::verbs::ack::AckPayload;
use zerotier_protocol::verbs::hello::{
    deserialize_hello_worlds, HelloPayload, HelloWorld, MANYTIER_ADVERTISED_PROTOCOL_VERSION,
};
use zerotier_protocol::verbs::network_config::{
    CertificateOfMembership, NetworkConfigPayload, NetworkCredentialsPayload,
};
use zerotier_protocol::verbs::ok::{OkPayload, OkSubPayload};
use zerotier_protocol::verbs::path_negotiation::PathNegotiationRequestPayload;
use zerotier_protocol::verbs::qos::QosMeasurementPayload;
use zerotier_protocol::verbs::remote_trace::RemoteTracePayload;
use zerotier_protocol::verbs::rendezvous::RendezvousPayload;
use zerotier_protocol::verbs::user_message::UserMessagePayload;
use zerotier_protocol::verbs::whois::WhoisRequest;
use zerotier_protocol::world::{World, WorldType};
use zerotier_protocol::{is_fragment, FragmentHeader, PacketHeader, ProtocolError};

use crate::controller::dictionary::Dictionary;
use crate::multicast::{MulticastGroupKey, MulticastManager};
use crate::network::{ConfigFailure, NetworkMember, NetworkMembership};
use crate::peer::PeerState;
use crate::root::RootManager;
use crate::switch::{RouteDecision, Switch};
use crate::topology::Topology;

/// Actions the node wants the transport layer to perform.
///
/// The node is transport-agnostic -- it returns actions instead of calling
/// transport directly. This enables WASM compatibility.
#[derive(Debug)]
pub enum NodeAction {
    /// Send data to a specific network address.
    SendTo { data: Vec<u8>, address: SocketAddr },
    /// Request the caller to resolve these ZeroTier addresses via WHOIS.
    WhoisNeeded { addresses: Vec<[u8; 5]> },
    /// Destination IP not in the member directory; a config refresh was
    /// requested. Hold the packet.
    DestinationUnknown { network_id: u64 },
    /// An Ethernet frame was received from the virtual network, ready to write to TUN.
    /// Contains raw payload (ethertype indicates IPv4/IPv6/ARP).
    FrameReceived {
        network_id: u64,
        src_mac: [u8; 6],
        dest_mac: [u8; 6],
        ethertype: u16,
        payload: Vec<u8>,
    },
    /// An ARP/NDP reply was generated locally, write to TUN.
    LocalReply {
        network_id: u64,
        ethertype: u16,
        payload: Vec<u8>,
    },
    /// A NETWORK_CONFIG was received and applied to the network membership.
    /// The daemon should create/update TUN device and assign IPs.
    NetworkConfigured {
        network_id: u64,
        /// Raw dictionary data from the config (daemon parses for IPs/routes).
        dict_data: Vec<u8>,
    },
    /// A NETWORK_CONFIG_REQUEST was received (verb 0x0b).
    /// The controller role should respond with NETWORK_CONFIG + NETWORK_CREDENTIALS.
    NetworkConfigRequested {
        /// Source ZT address requesting the config.
        requester_address: [u8; 5],
        /// Network ID from the request payload.
        network_id: u64,
        /// Dictionary data from the request.
        dict_data: Vec<u8>,
        /// Physical address of the requester (for sending response).
        from: core::net::SocketAddr,
        /// Packet ID from the request (for OK response correlation).
        packet_id: u64,
    },
    /// A USER_MESSAGE (verb 0x14) was received.
    UserMessageReceived {
        origin: [u8; 5],
        type_id: u64,
        data: Vec<u8>,
    },
    /// A REMOTE_TRACE (verb 0x15) was received.
    RemoteTraceReceived { origin: [u8; 5], data: Vec<u8> },
    /// A PATH_NEGOTIATION_REQUEST (verb 0x16) was received.
    PathNegotiationReceived { origin: [u8; 5], utility: i16 },
    /// A root sent a newer, validly signed version of our planet or of a
    /// moon we orbit, and it replaced the old one. `data` is the world in
    /// its stored format; the host should save it.
    WorldUpdated {
        world_id: u64,
        is_moon: bool,
        data: Vec<u8>,
    },
}

#[derive(Debug, Clone, Copy)]
struct PendingMulticastGather {
    packet_id: u64,
    requested_at_ms: u64,
    network_id: u64,
    mac: [u8; 6],
    adi: u32,
}

#[derive(Debug, Clone)]
struct PendingNetworkConfig {
    network_id: u64,
    config_update_id: u64,
    total_length: usize,
    data: Vec<u8>,
    received: Vec<bool>,
    received_bytes: usize,
}

impl PendingNetworkConfig {
    fn new(network_id: u64, config_update_id: u64, total_length: usize) -> Self {
        Self {
            network_id,
            config_update_id,
            total_length,
            data: vec![0u8; total_length],
            received: vec![false; total_length],
            received_bytes: 0,
        }
    }

    fn ingest(&mut self, chunk_index: usize, chunk: &[u8]) {
        for (offset, &byte) in chunk.iter().enumerate() {
            let index = chunk_index + offset;
            self.data[index] = byte;
            if !self.received[index] {
                self.received[index] = true;
                self.received_bytes += 1;
            }
        }
    }

    fn is_complete(&self) -> bool {
        self.received_bytes == self.total_length
    }
}

#[derive(Debug, Clone)]
struct PendingEncryptedPacket {
    source: [u8; 5],
    from: SocketAddr,
    packet_id: u64,
    received_at_ms: u64,
    data: Vec<u8>,
}

// ZeroTierOne 1.14.2 uses a 1432-byte physical MTU for packet buffers.
#[cfg(feature = "native")]
const ZT_PACKET_DECOMPRESS_CAPACITY: usize = ZT_MAX_PACKET_FRAGMENTS * 1432;
const ZT_PENDING_ENCRYPTED_PACKET_LIMIT: usize = 32;
const ZT_PENDING_ENCRYPTED_PACKET_TTL_MS: u64 = 30_000;
/// Upper bound on an assembled NETWORK_CONFIG dictionary. Real-world configs
/// (rules, routes, tags/capabilities) are at most tens of KB; this caps the
/// `total_length` field an untrusted peer can supply before we allocate
/// buffers for it, preventing a multi-GB allocation from one crafted chunk.
const ZT_MAX_NETWORK_CONFIG_SIZE: usize = 1_048_576;

/// The main ZeroTier VL1 node engine.
/// ZT_NETWORKCONFIG_FLAG_ENABLE_BROADCAST in a config's `f` value.
const NETWORK_CONFIG_FLAG_ENABLE_BROADCAST: u64 = 0x02;

/// Coarse IP scope, as ZeroTierOne's InetAddress::ipScope classifies them.
#[derive(PartialEq, Eq)]
enum IpScope {
    Unusable,
    LinkLocal,
    Private,
    Shared,
    Global,
}

fn ip_scope(ip: IpAddr) -> IpScope {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if v4.is_unspecified() || v4.is_loopback() || v4.is_multicast() || v4.is_broadcast() {
                IpScope::Unusable
            } else if v4.is_link_local() {
                IpScope::LinkLocal
            } else if v4.is_private() {
                IpScope::Private
            } else if o[0] == 100 && (o[1] & 0xc0) == 64 {
                IpScope::Shared
            } else {
                IpScope::Global
            }
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            if v6.is_unspecified() || v6.is_loopback() || v6.is_multicast() {
                IpScope::Unusable
            } else if first & 0xffc0 == 0xfe80 {
                IpScope::LinkLocal
            } else if first & 0xfe00 == 0xfc00 {
                IpScope::Private
            } else {
                IpScope::Global
            }
        }
    }
}

/// A reported surface is only believed when it is in the same scope as the
/// reporter's address, so a LAN peer cannot make us advertise a LAN address
/// as public or the reverse (SelfAwareness::iam).
fn same_reportable_scope(surface: IpAddr, reporter: IpAddr) -> bool {
    let scope = ip_scope(surface);
    scope != IpScope::Unusable && scope == ip_scope(reporter)
}

/// Upper bound on local endpoints advertised or probed per peer.
const MAX_LOCAL_ADDRESSES: usize = 8;

/// Packet IDs of the requests we sent that solicit an OK. Bounded like
/// ZeroTier One's expecting-replies table (node/Node.hpp): the oldest
/// entry is forgotten first.
#[derive(Default)]
struct ExpectedReplies {
    order: VecDeque<u64>,
    ids: BTreeSet<u64>,
}

impl ExpectedReplies {
    const CAPACITY: usize = 8192;

    fn insert(&mut self, packet_id: u64) {
        if self.ids.insert(packet_id) {
            self.order.push_back(packet_id);
            if self.order.len() > Self::CAPACITY {
                if let Some(oldest) = self.order.pop_front() {
                    self.ids.remove(&oldest);
                }
            }
        }
    }

    fn contains(&self, packet_id: u64) -> bool {
        self.ids.contains(&packet_id)
    }
}

pub struct Node {
    pub identity: Identity,
    /// Local UDP endpoints pushed to network peers (PUSH_DIRECT_PATHS).
    pub local_addresses: Vec<SocketAddr>,
    /// Peer table and root tracking.
    pub topology: Topology,
    /// Root server communication.
    pub root_manager: RootManager,
    /// Fragment reassembly buffer.
    reassembly: ReassemblyBuffer,
    /// Pending outbound actions.
    actions: Vec<NodeAction>,
    next_packet_id: u64,
    /// VL2 network membership (one per joined network).
    pub networks: Vec<NetworkMembership>,
    pub multicast_manager: MulticastManager,
    pending_multicast_gathers: Vec<PendingMulticastGather>,
    pending_network_configs: Vec<PendingNetworkConfig>,
    pending_encrypted_packets: Vec<PendingEncryptedPacket>,
    /// Physical addresses we received an authenticated packet from, and
    /// when; only these may use us as a relay.
    trusted_paths: BTreeMap<SocketAddr, u64>,
    /// Last RENDEZVOUS introduction per unordered peer pair.
    last_unite: BTreeMap<([u8; 5], [u8; 5]), u64>,
    expected_replies: ExpectedReplies,
    /// Our external address as each peer we HELLO'd directly reported it
    /// (ZeroTierOne SelfAwareness), keyed by that peer's address.
    external_surfaces: BTreeMap<SocketAddr, (SocketAddr, u64)>,
    /// xorshift state behind the rules' MATCH_RANDOM.
    pub(crate) filter_rng: u64,
}

impl Node {
    /// Create a new node with the given identity and planet data.
    ///
    /// Parses the planet binary to discover root servers.
    pub fn new(
        identity: Identity,
        planet_data: &[u8],
        initial_packet_id: u64,
    ) -> Result<Self, ProtocolError> {
        let planet = zerotier_protocol::world::World::deserialize(planet_data)?;
        let mut topology = Topology::new();
        topology.load_planet(planet);

        Ok(Node {
            root_manager: RootManager::new(),
            identity,
            local_addresses: Vec::new(),
            topology,
            reassembly: ReassemblyBuffer::new(256),
            actions: Vec::new(),
            // Bootstrap HELLOs may use the initial seed value directly; start the
            // allocator one step ahead so the first post-bootstrap encrypted
            // packet cannot reuse that packet ID.
            next_packet_id: match initial_packet_id.wrapping_add(1) {
                0 => 1,
                next => next,
            },
            networks: Vec::new(),
            multicast_manager: MulticastManager::new(),
            pending_multicast_gathers: Vec::new(),
            pending_network_configs: Vec::new(),
            pending_encrypted_packets: Vec::new(),
            trusted_paths: BTreeMap::new(),
            last_unite: BTreeMap::new(),
            expected_replies: ExpectedReplies::default(),
            external_surfaces: BTreeMap::new(),
            filter_rng: (initial_packet_id ^ 0x9e37_79b9_7f4a_7c15) | 1,
        })
    }

    /// Push an action onto the pending actions list.
    ///
    /// Used by VL2 handlers (in vl2.rs) that need to enqueue actions on the node.
    pub fn push_action(&mut self, action: NodeAction) {
        self.actions.push(action);
    }

    pub fn allocate_packet_id(&mut self) -> u64 {
        let packet_id = self.next_packet_id;
        self.next_packet_id = self.next_packet_id.wrapping_add(1);
        if self.next_packet_id == 0 {
            self.next_packet_id = 1;
        }
        packet_id
    }

    /// Allocate the ID of a request that expects an OK; only OKs referring
    /// to such IDs are accepted.
    pub fn allocate_request_id(&mut self) -> u64 {
        let packet_id = self.allocate_packet_id();
        self.expected_replies.insert(packet_id);
        packet_id
    }

    /// Apply the valid successors among back-to-back serialized worlds and
    /// report each one so the host can store it.
    fn apply_world_updates(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            let Ok((world, used)) = World::deserialize_prefix(data) else {
                return;
            };
            let serialized = data[..used].to_vec();
            data = &data[used..];
            let (world_type, world_id) = (world.world_type, world.id);
            if self.topology.apply_world_update(world) {
                tracing::info!(
                    target: "manytier",
                    event = "world_updated",
                    world_id = %format_args!("{world_id:016x}"),
                    world_type = ?world_type,
                    "applied a newer planet/moon from a root"
                );
                self.actions.push(NodeAction::WorldUpdated {
                    world_id,
                    is_moon: world_type == WorldType::Moon,
                    data: serialized,
                });
            }
        }
    }

    /// The worlds we orbit, as listed at the end of our HELLOs.
    fn hello_worlds(&self) -> Vec<HelloWorld> {
        self.topology
            .moons
            .iter()
            .map(|moon| HelloWorld {
                world_type: moon.world_type.to_byte(),
                id: moon.id,
                timestamp: moon.timestamp,
            })
            .collect()
    }

    /// Serialized worlds to put in an OK(HELLO): our planet if the sender
    /// has an older version of it, and each moon it listed that we hold a
    /// newer version of.
    fn world_updates_for(
        &self,
        planet_id: u64,
        planet_timestamp: u64,
        listed: &[HelloWorld],
    ) -> Vec<u8> {
        let planet = self
            .topology
            .planet
            .iter()
            .filter(|planet| planet.id == planet_id && planet.timestamp > planet_timestamp);
        let moons = self.topology.moons.iter().filter(|moon| {
            listed.iter().any(|w| {
                w.id == moon.id && w.world_type == WORLD_TYPE_MOON && moon.timestamp > w.timestamp
            })
        });
        let mut out = Vec::new();
        let mut buf = vec![0u8; 8192];
        for world in planet.chain(moons) {
            if let Ok(len) = world.serialize(&mut buf) {
                out.extend_from_slice(&buf[..len]);
            }
        }
        out
    }

    /// Did we send a request with this packet ID (recently enough)?
    pub fn expecting_reply_to(&self, packet_id: u64) -> bool {
        self.expected_replies.contains(packet_id)
    }

    /// Join a virtual network by adding its membership state.
    pub fn join_network(&mut self, membership: NetworkMembership) {
        // Avoid duplicates
        if self
            .networks
            .iter()
            .any(|n| n.network_id == membership.network_id)
        {
            return;
        }

        let network_id = membership.network_id;
        self.networks.push(membership);
        self.refresh_multicast_groups(network_id);
    }

    /// Recompute the groups we announce for a network after our addresses
    /// or its flags changed, and announce them on the next tick if they did.
    fn refresh_multicast_groups(&mut self, network_id: u64) {
        let our_address = *self.identity.address.as_bytes();
        if let Some(net) = self.find_network_mut(network_id) {
            let groups = net.wanted_multicast_groups(&our_address);
            if groups != net.multicast_groups {
                net.multicast_groups = groups;
                net.last_multicast_like = 0;
            }
        }
    }

    pub fn find_network(&self, network_id: u64) -> Option<&NetworkMembership> {
        self.networks.iter().find(|n| n.network_id == network_id)
    }

    /// Find a network membership by network ID (mutable reference).
    pub fn find_network_mut(&mut self, network_id: u64) -> Option<&mut NetworkMembership> {
        self.networks
            .iter_mut()
            .find(|n| n.network_id == network_id)
    }

    /// Whether the node is connected to the network, as ZeroTier One decides
    /// it (Node::processBackgroundTasks): an authenticated packet from a root
    /// of our planet or of a moon arrived within ZT_PEER_ACTIVITY_TIMEOUT, or
    /// this node is one of those roots.
    pub fn online(&self, now_ms: u64) -> bool {
        let our_address = self.identity.address.as_bytes();
        self.topology.roots.iter().any(|root| {
            root == our_address
                || self.topology.get_peer(root).is_some_and(|peer| {
                    matches!(peer.state, PeerState::Active { last_receive, .. }
                        if now_ms.saturating_sub(last_receive) < ZT_PEER_ACTIVITY_TIMEOUT)
                })
        })
    }

    fn apply_network_config(&mut self, network_id: u64, dict_data: &[u8]) {
        let our_address = *self.identity.address.as_bytes();
        if let Some(net) = self.find_network_mut(network_id) {
            if let Some(mtu) = network_mtu_from_dict_data(dict_data) {
                net.mtu = mtu;
            }

            // Extract our IP assignments and COM from the network config dictionary.
            let dict = match Dictionary::deserialize(dict_data) {
                Ok(dict) => Some(dict),
                Err(error) => {
                    tracing::warn!(
                        target: "manytier",
                        event = "network_config_dict_decode_failed",
                        network_id = %format_args!("{:016x}", network_id),
                        error = %error,
                        len = dict_data.len(),
                        first_nul = ?dict_data.iter().position(|byte| *byte == 0),
                        first_cr = ?dict_data.iter().position(|byte| *byte == b'\r'),
                        first_lf = ?dict_data.iter().position(|byte| *byte == b'\n'),
                        first_eq = ?dict_data.iter().position(|byte| *byte == b'='),
                        prefix = %summarize_dict_bytes_hex(dict_data, 96),
                        suffix = %summarize_dict_bytes_hex_tail(dict_data, 48),
                        ascii = %summarize_dict_ascii_preview(dict_data, 96),
                        "failed to decode network config dictionary"
                    );
                    None
                }
            };
            if let Some(dict) = dict {
                tracing::info!(
                    target: "manytier",
                    event = "network_config_dict_decoded",
                    network_id = %format_args!("{:016x}", network_id),
                    text_entries = %summarize_dict_text_entries(&dict),
                    binary_entries = %summarize_dict_binary_entries(&dict),
                    i_len = dict.get_binary("I").map(|data| data.len()).unwrap_or(0),
                    c_len = dict.get_binary("C").map(|data| data.len()).unwrap_or(0),
                    rt_len = dict.get_binary("RT").map(|data| data.len()).unwrap_or(0),
                    pm_len = dict.get_binary("PM").map(|data| data.len()).unwrap_or(0),
                    v4s = dict.get_text("v4s").unwrap_or(""),
                    v6s = dict.get_text("v6s").unwrap_or(""),
                    "decoded network config dictionary"
                );

                net.name = dict.get_text("n").unwrap_or_default().into();

                if let Some(com_data) = dict.get_binary("C") {
                    if let Ok((com, _)) = CertificateOfMembership::deserialize(com_data) {
                        net.our_com = Some(com);
                    }
                }

                let mut parsed_assignment = false;
                if let Some(ip_data) = dict.get_binary("I") {
                    let mut pos = 0;
                    while pos < ip_data.len() {
                        match InetAddress::deserialize(&ip_data[pos..]) {
                            Ok((inet, consumed)) => {
                                match inet {
                                    InetAddress::V4 { ip, port } => {
                                        let ip = Ipv4Addr::from(ip);
                                        net.assigned_ipv4 = Some(ip);
                                        parsed_assignment = true;
                                        tracing::info!(
                                            target: "manytier",
                                            event = "ip_assignment_received",
                                            source = "I",
                                            ip = %ip,
                                            prefix = port,
                                            "applied IPv4 assignment"
                                        );
                                    }
                                    InetAddress::V6 { ip, port } => {
                                        let ip = Ipv6Addr::from(ip);
                                        net.assigned_ipv6 = Some(ip);
                                        parsed_assignment = true;
                                        tracing::info!(
                                            target: "manytier",
                                            event = "ip_assignment_received",
                                            source = "I",
                                            ip = %ip,
                                            prefix = port,
                                            "applied IPv6 assignment"
                                        );
                                    }
                                    InetAddress::Null => {}
                                }
                                pos += consumed;
                            }
                            Err(error) => {
                                tracing::warn!(
                                    target: "manytier",
                                    event = "network_config_static_ip_decode_failed",
                                    offset = pos,
                                    first_tag = ip_data.get(pos).copied().unwrap_or_default(),
                                    error = %error,
                                    "failed to decode static IP assignment blob"
                                );
                                break;
                            }
                        }
                    }
                }
                if !parsed_assignment {
                    apply_legacy_ip_assignments(net, &dict);
                }

                // Extract managed routes from "RT" key
                if let Some(rt_data) = dict.get_binary("RT") {
                    let new_routes = crate::network::parse_routes(rt_data);
                    if !new_routes.is_empty() {
                        net.routes = new_routes;
                    }
                }
            }

            if let Some((members, peer_coms)) =
                peer_directory_from_dict_data(dict_data, network_id, our_address)
            {
                net.members = members;
                net.peer_coms = peer_coms;
            }
        }
    }

    fn handle_multicast_gather_ok(&mut self, packet_id: u64, data: &[u8], now_ms: u64) {
        let pending_index = match self
            .pending_multicast_gathers
            .iter()
            .position(|pending| pending.packet_id == packet_id)
        {
            Some(index) => index,
            None => return,
        };
        let pending = self.pending_multicast_gathers.swap_remove(pending_index);

        // OK(MULTICAST_GATHER) payload (ZeroTierOne node/Packet.hpp,
        // node/Multicaster.cpp gather): network id (8), group MAC (6),
        // ADI (4), total known (u32), count (u16), then 5-byte addresses.
        if data.len() < 24 {
            return;
        }
        let network_id = u64::from_be_bytes(data[0..8].try_into().unwrap_or([0; 8]));
        let adi = u32::from_be_bytes([data[14], data[15], data[16], data[17]]);
        if network_id != pending.network_id || data[8..14] != pending.mac || adi != pending.adi {
            return;
        }
        let count = u16::from_be_bytes([data[22], data[23]]) as usize;
        if data.len() < 24 + count * 5 {
            return;
        }

        for chunk in data[24..24 + count * 5].chunks_exact(5) {
            let mut subscriber = [0u8; 5];
            subscriber.copy_from_slice(chunk);
            self.multicast_manager.subscribe(
                pending.network_id,
                pending.mac,
                pending.adi,
                subscriber,
                now_ms,
            );
        }
    }

    /// Derive the peer-authentication key from a known identity.
    ///
    /// Initial HELLO and OK(HELLO) packets are authenticated before the peer
    /// transitions to `Active`, so callers cannot rely on `PeerState` alone.
    pub fn shared_secret_for_peer(&self, address: &[u8; 5]) -> Option<[u8; 48]> {
        let peer = self.topology.get_peer(address)?;
        if let Some(secret) = peer.shared_secret() {
            return Some(*secret);
        }

        let our_secret = self.identity.secret.as_ref()?;
        let their_dh_pubkey = x25519_dalek::PublicKey::from(peer.identity.public_key.dh);
        Some(zerotier_crypto::key_agreement::key_agree(
            &our_secret.dh,
            &their_dh_pubkey,
        ))
    }

    pub fn aes_keys_for_peer(&self, address: &[u8; 5]) -> Option<([u8; 32], [u8; 32])> {
        let peer = self.topology.get_peer(address)?;
        let (k0, k1) = peer.aes_keys()?;
        Some((*k0, *k1))
    }

    fn queue_pending_encrypted_packet(
        &mut self,
        source: [u8; 5],
        from: SocketAddr,
        packet_id: u64,
        received_at_ms: u64,
        data: &[u8],
    ) {
        self.pending_encrypted_packets.retain(|pending| {
            received_at_ms.saturating_sub(pending.received_at_ms)
                <= ZT_PENDING_ENCRYPTED_PACKET_TTL_MS
        });

        if self.pending_encrypted_packets.iter().any(|pending| {
            pending.source == source && pending.from == from && pending.packet_id == packet_id
        }) {
            return;
        }

        if self.pending_encrypted_packets.len() >= ZT_PENDING_ENCRYPTED_PACKET_LIMIT {
            self.pending_encrypted_packets.remove(0);
        }

        tracing::debug!(
            target: "manytier",
            event = "pending_encrypted_packet_queued",
            source = %format_args!(
                "{:02x}{:02x}{:02x}{:02x}{:02x}",
                source[0], source[1], source[2], source[3], source[4]
            ),
            from = %from,
            packet_id,
            packet_len = data.len(),
            "queued relayed encrypted packet pending WHOIS"
        );

        self.pending_encrypted_packets.push(PendingEncryptedPacket {
            source,
            from,
            packet_id,
            received_at_ms,
            data: data.to_vec(),
        });
    }

    fn replay_pending_encrypted_packets_for(&mut self, source: &[u8; 5], now_ms: u64) {
        let mut index = 0;
        let mut pending = Vec::new();
        while index < self.pending_encrypted_packets.len() {
            if &self.pending_encrypted_packets[index].source == source {
                pending.push(self.pending_encrypted_packets.remove(index));
            } else {
                index += 1;
            }
        }

        if pending.is_empty() {
            return;
        }

        tracing::info!(
            target: "manytier",
            event = "pending_encrypted_packets_replaying",
            source = %format_args!(
                "{:02x}{:02x}{:02x}{:02x}{:02x}",
                source[0], source[1], source[2], source[3], source[4]
            ),
            count = pending.len(),
            "replaying relayed encrypted packets after WHOIS"
        );

        for mut buffered in pending {
            let replay_now = core::cmp::max(now_ms, buffered.received_at_ms);
            let mut preserved_actions = core::mem::take(&mut self.actions);
            let replayed_actions =
                self.receive_packet(buffered.data.as_mut_slice(), buffered.from, replay_now);
            preserved_actions.extend(replayed_actions);
            self.actions = preserved_actions;
        }
    }

    /// Send WHOIS requests to roots for the given addresses.
    /// Returns SendTo actions with the WHOIS packets.
    /// Zero-hop packets come from the sender's own address.
    fn arrived_directly(data: &[u8]) -> bool {
        PacketHeader::from_bytes(data)
            .map(|header| header.hops() == 0)
            .unwrap_or(false)
    }

    /// Caller filters loopback, link-local and tunnel addresses.
    pub fn set_local_addresses(&mut self, mut addresses: Vec<SocketAddr>) {
        addresses.sort();
        addresses.dedup();
        addresses.truncate(MAX_LOCAL_ADDRESSES);
        self.local_addresses = addresses;
    }

    /// HELLO `target`; the path is recorded when OK(HELLO) arrives from it.
    fn send_probe_hello(
        &mut self,
        peer_address: &[u8; 5],
        target: SocketAddr,
        now_ms: u64,
        reason: &'static str,
    ) {
        if self.identity.secret.is_none() {
            return;
        }
        let hello_secret = self
            .shared_secret_for_peer(peer_address)
            .unwrap_or([0u8; 48]);
        let planet_id = self
            .topology
            .planet
            .as_ref()
            .map(|p| p.id)
            .unwrap_or(zerotier_protocol::constants::WORLD_ID_EARTH);
        let planet_ts = self
            .topology
            .planet
            .as_ref()
            .map(|p| p.timestamp)
            .unwrap_or(0);
        let packet_id = self.allocate_request_id();
        let mut buf = [0u8; 512];
        if let Ok((len, _)) = RootManager::build_hello(
            &self.identity,
            peer_address,
            target,
            now_ms,
            packet_id,
            &hello_secret,
            &mut buf,
            planet_id,
            planet_ts,
            &self.hello_worlds(),
        ) {
            tracing::info!(
                target: "manytier",
                event = "hello_sent",
                peer = %format_args!("{:02x}{:02x}{:02x}{:02x}{:02x}",
                    peer_address[0], peer_address[1], peer_address[2],
                    peer_address[3], peer_address[4]),
                endpoint = %target,
                "{}",
                reason
            );
            self.actions.push(NodeAction::SendTo {
                data: buf[..len].to_vec(),
                address: target,
            });
        }
    }

    /// PUSH_DIRECT_PATHS to active network peers.
    /// Endpoints worth pushing to peers: our local interface addresses and
    /// the external addresses peers saw us at, as ZeroTier One pushes
    /// `directPaths()` plus `SelfAwareness::whoami()`.
    fn advertised_endpoints(&self, now_ms: u64) -> Vec<SocketAddr> {
        let mut endpoints = self.local_addresses.clone();
        for (surface, seen) in self.external_surfaces.values() {
            if now_ms.saturating_sub(*seen) < ZT_SELFAWARENESS_ENTRY_TIMEOUT
                && !endpoints.contains(surface)
            {
                endpoints.push(*surface);
            }
        }
        endpoints.truncate(MAX_LOCAL_ADDRESSES);
        endpoints
    }

    fn push_direct_paths(&mut self, now_ms: u64) {
        let endpoints = self.advertised_endpoints(now_ms);
        if endpoints.is_empty() {
            return;
        }
        let members: BTreeSet<[u8; 5]> = self
            .networks
            .iter()
            .flat_map(|net| net.members.iter().map(|member| member.zt_address))
            .collect();
        let targets: Vec<([u8; 5], SocketAddr)> = self
            .topology
            .peers
            .iter()
            .filter(|(addr, peer)| {
                !peer.is_root
                    && members.contains(*addr)
                    && matches!(peer.state, PeerState::Active { .. })
                    && (peer.last_direct_path_push == 0
                        || now_ms.saturating_sub(peer.last_direct_path_push)
                            >= if peer.has_direct_path(now_ms) {
                                ZT_DIRECT_PATH_PUSH_INTERVAL_HAVEPATH
                            } else {
                                ZT_DIRECT_PATH_PUSH_INTERVAL
                            })
            })
            .filter_map(|(addr, peer)| peer.best_path(now_ms).map(|path| (*addr, path.address)))
            .collect();

        for (addr, phys_addr) in targets {
            let Some(shared_secret) = self.shared_secret_for_peer(&addr) else {
                continue;
            };
            let payload = zerotier_protocol::verbs::push_direct::PushDirectPathsPayload {
                paths: endpoints
                    .iter()
                    .map(
                        |endpoint| zerotier_protocol::verbs::push_direct::DirectPath {
                            flags: 0,
                            address: InetAddress::from_socket_addr(*endpoint),
                        },
                    )
                    .collect(),
            };
            let mut buf = [0u8; 512];
            let len = payload.serialize(&mut buf);
            let packet_id = self.allocate_packet_id();
            let our_address = *self.identity.address.as_bytes();
            if let Some(packet) = crate::vl2::build_encrypted_verb_packet(
                packet_id,
                &our_address,
                &addr,
                Verb::PushDirectPaths,
                &buf[..len],
                &shared_secret,
            ) {
                tracing::info!(
                    target: "manytier",
                    event = "push_direct_paths_sent",
                    peer = %format_args!("{:02x}{:02x}{:02x}{:02x}{:02x}",
                        addr[0], addr[1], addr[2], addr[3], addr[4]),
                    num_paths = endpoints.len(),
                    "sent PUSH_DIRECT_PATHS"
                );
                self.actions.push(NodeAction::SendTo {
                    data: packet,
                    address: phys_addr,
                });
                if let Some(peer) = self.topology.get_peer_mut(&addr) {
                    peer.last_direct_path_push = now_ms;
                }
            }
        }
    }

    /// Identity already validated for this address?
    fn identity_already_validated(&self, identity: &Identity) -> bool {
        self.topology
            .get_peer(identity.address.as_bytes())
            .map(|peer| peer.identity.public_key.to_bytes() == identity.public_key.to_bytes())
            .unwrap_or(false)
    }

    pub fn send_whois(&mut self, addresses: &[[u8; 5]], now_ms: u64) -> Vec<NodeAction> {
        let mut actions = Vec::new();
        for root_addr in &self.topology.roots.clone() {
            let Some(path_address) = self
                .topology
                .get_peer(root_addr)
                .and_then(|root_peer| root_peer.best_path(now_ms))
                .map(|path| path.address)
            else {
                continue;
            };
            let shared_secret = match self.shared_secret_for_peer(root_addr) {
                Some(secret) => secret,
                None => continue,
            };
            let packet_id = self.allocate_request_id();
            let mut buf = [0u8; 512];
            if let Ok((len, _packet_id)) = crate::root::RootManager::build_whois(
                &self.identity,
                root_addr,
                addresses,
                &shared_secret,
                packet_id,
                &mut buf,
            ) {
                actions.push(NodeAction::SendTo {
                    data: buf[..len].to_vec(),
                    address: path_address,
                });
            }
            break; // Send to first reachable root
        }
        actions
    }

    /// Process a received packet. Returns actions for the transport layer.
    pub fn receive_packet(
        &mut self,
        data: &mut [u8],
        from: SocketAddr,
        now_ms: u64,
    ) -> Vec<NodeAction> {
        self.actions.clear();

        if is_fragment(data) {
            self.handle_fragment(data, from, now_ms);
            return core::mem::take(&mut self.actions);
        }

        if data.len() < ZT_PROTO_MIN_PACKET_LENGTH {
            return core::mem::take(&mut self.actions);
        }

        // The head of a fragmented series addressed to us is held until the
        // fragments arrive (ZeroTierOne node/Switch.cpp); a head in transit
        // for someone else is relayed like any other packet.
        let head = PacketHeader::from_bytes(data)
            .filter(|hdr| hdr.is_fragmented() && hdr.dest == *self.identity.address.as_bytes())
            .map(|hdr| hdr.packet_id());
        if let Some(packet_id) = head {
            if let Some(mut assembled) =
                self.reassembly
                    .insert_head(packet_id, data.to_vec(), now_ms)
            {
                self.process_whole_packet(&mut assembled, from, now_ms);
            }
            return core::mem::take(&mut self.actions);
        }

        self.process_whole_packet(data, from, now_ms);
        core::mem::take(&mut self.actions)
    }

    /// Process a complete (unfragmented or reassembled) packet, pushing the
    /// resulting actions onto `self.actions`.
    fn process_whole_packet(&mut self, data: &mut [u8], from: SocketAddr, now_ms: u64) {
        // Parse header (read-only) to get routing info
        let dest;
        let source;
        let cipher_suite;
        let verb_id;
        let packet_id;
        {
            let hdr = match PacketHeader::from_bytes(data) {
                Some(h) => h,
                None => return,
            };
            dest = hdr.dest;
            source = hdr.source_address();
            cipher_suite = hdr.cipher_suite();
            verb_id = hdr.verb_id();
            packet_id = hdr.packet_id();
        }

        // Nothing legitimate arrives claiming to come from us
        // (ZeroTierOne node/Switch.cpp onRemotePacket).
        if source == *self.identity.address.as_bytes() {
            return;
        }

        // Check if destined for us
        if dest != *self.identity.address.as_bytes() {
            self.handle_relay(data, from, now_ms);
            return;
        }

        // Dearmor packet (verify MAC, optionally decrypt)
        let dearmored = self.dearmor(data, &source, cipher_suite, verb_id);
        if !dearmored {
            // Only HELLO authenticates itself (its handler verifies the MAC
            // with the identity it carries); every other verb whose MAC did
            // not verify, whatever its cipher suite, is dropped as in
            // ZeroTierOne node/IncomingPacket.cpp `tryDecode`.
            if verb_id != Verb::Hello.to_byte() {
                let source_known = self.topology.get_peer(&source).is_some();
                let from_known_root_path = self.topology.roots.iter().any(|root_addr| {
                    self.topology
                        .get_peer(root_addr)
                        .map(|root_peer| root_peer.paths.iter().any(|path| path.address == from))
                        .unwrap_or(false)
                });
                if !source_known && from_known_root_path {
                    self.queue_pending_encrypted_packet(source, from, packet_id, now_ms, data);
                    tracing::info!(
                        target: "manytier",
                        event = "whois_requested_for_unknown_relay_source",
                        source = %format_args!("{:02x}{:02x}{:02x}{:02x}{:02x}",
                            source[0], source[1], source[2], source[3], source[4]),
                        from = %from,
                        "requesting WHOIS for unknown source after relayed encrypted packet"
                    );
                    self.actions.push(NodeAction::WhoisNeeded {
                        addresses: vec![source],
                    });
                }
                tracing::warn!(
                    target: "manytier",
                    event = "dearmor_failed",
                    cipher_suite = cipher_suite,
                    verb_id,
                    packet_id,
                    source = %format_args!("{:02x}{:02x}{:02x}{:02x}{:02x}",
                        source[0], source[1], source[2], source[3], source[4]),
                    from = %from,
                    packet_len = data.len(),
                    "packet dearmor failed: dropping"
                );
                return;
            }
        }

        let mut decompressed_packet =
            if dearmored && (data[ZT_PACKET_IDX_VERB] & VERB_FLAG_COMPRESSED != 0) {
                match decompress_packet(data) {
                    Some(packet) => Some(packet),
                    None => {
                        tracing::warn!(
                            target: "manytier",
                            event = "packet_decompress_failed",
                            cipher_suite = cipher_suite,
                            packet_id,
                            source = %format_args!("{:02x}{:02x}{:02x}{:02x}{:02x}",
                                source[0], source[1], source[2], source[3], source[4]),
                            from = %from,
                            packet_len = data.len(),
                            "compressed packet decompression failed: dropping"
                        );
                        return;
                    }
                }
            } else {
                None
            };
        let packet: &mut [u8] = match decompressed_packet.as_mut() {
            Some(packet) => packet.as_mut_slice(),
            None => data,
        };

        // Re-read verb after potential decryption and decompression
        let verb_id = if dearmored {
            packet[ZT_PACKET_IDX_VERB] & 0x1f
        } else {
            verb_id
        };

        // Determine if this packet arrived via relay (from a root's physical address)
        let is_relayed = self.topology.roots.iter().any(|root_addr| {
            if *root_addr == source {
                return false; // Packet FROM a root is not relayed
            }
            self.topology
                .peers
                .get(root_addr)
                .map(|rp| rp.paths.iter().any(|p| p.address == from))
                .unwrap_or(false)
        });

        // Update source peer's path and promote if direct. A HELLO is not
        // authenticated yet at this point (its handler verifies the MAC and
        // records the path itself), so an unverified header must not touch
        // peer state.
        if dearmored && !is_relayed {
            self.trusted_paths.insert(from, now_ms);
        }
        if let Some(peer) = self.topology.get_peer_mut(&source).filter(|_| dearmored) {
            if !is_relayed {
                // Check if path was relay before promotion for logging
                let was_relay = peer.paths.iter().any(|p| p.address == from && !p.is_direct);
                peer.promote_path(from, now_ms);
                if was_relay {
                    tracing::info!(
                        target: "manytier",
                        event = "path_promoted",
                        peer = %format_args!("{:02x}{:02x}{:02x}{:02x}{:02x}", source[0], source[1], source[2], source[3], source[4]),
                        "path promoted to direct"
                    );
                }
            } else {
                peer.add_path(from, false, now_ms);
            }

            if let PeerState::Active {
                ref mut last_receive,
                ..
            } = peer.state
            {
                *last_receive = now_ms;
            }
        }

        // Extract verb payload (after verb byte at offset 28)
        let verb_payload = if packet.len() > ZT_PACKET_IDX_PAYLOAD {
            &packet[ZT_PACKET_IDX_PAYLOAD..]
        } else {
            &[] as &[u8]
        };

        match Verb::from_byte(verb_id) {
            Some(Verb::Hello) => self.handle_hello(packet, from, now_ms, packet_id),
            Some(Verb::Ok) => self.handle_ok(packet, from, now_ms),
            Some(Verb::Error) => self.handle_error(packet, from, now_ms),
            Some(Verb::Whois) => self.handle_whois(packet, from, now_ms),
            Some(Verb::Rendezvous) => self.handle_rendezvous(packet, from, now_ms),
            Some(Verb::Echo) => self.handle_echo(packet, from, now_ms, packet_id),
            Some(Verb::PushDirectPaths) => self.handle_push_direct_paths(packet, from, now_ms),
            Some(Verb::NetworkConfig) => self.handle_network_config(packet, from, now_ms),
            Some(Verb::NetworkCredentials) => self.handle_network_credentials(packet, from, now_ms),
            Some(Verb::Frame) => {
                crate::vl2::handle_frame(self, &source, verb_payload, from, now_ms, packet_id)
            }
            Some(Verb::ExtFrame) => {
                crate::vl2::handle_ext_frame(self, &source, verb_payload, from, now_ms, packet_id)
            }
            Some(Verb::MulticastLike) => {
                crate::vl2::handle_multicast_like(self, &source, verb_payload, now_ms)
            }
            Some(Verb::MulticastGather) => crate::vl2::handle_multicast_gather(
                self,
                &source,
                verb_payload,
                from,
                now_ms,
                packet_id,
            ),
            Some(Verb::MulticastFrame) => crate::vl2::handle_multicast_frame(
                self,
                &source,
                verb_payload,
                from,
                now_ms,
                packet_id,
            ),
            Some(Verb::NetworkConfigRequest) => {
                // Emit action for external controller handling
                match zerotier_protocol::verbs::network_config::NetworkConfigRequestPayload::deserialize(verb_payload) {
                    Ok(req) => {
                        tracing::info!(
                            target: "manytier",
                            event = "network_config_request_received",
                            requester = %format_args!(
                                "{:02x}{:02x}{:02x}{:02x}{:02x}",
                                source[0], source[1], source[2], source[3], source[4]
                            ),
                            network_id = %format_args!("{:016x}", req.network_id),
                            dict_len = req.dict_data.len(),
                            "received NETWORK_CONFIG_REQUEST"
                        );
                        self.actions.push(NodeAction::NetworkConfigRequested {
                            requester_address: source,
                            network_id: req.network_id,
                            dict_data: req.dict_data,
                            from,
                            packet_id,
                        });
                    }
                    Err(error) => {
                        tracing::warn!(
                            target: "manytier",
                            event = "network_config_request_decode_failed",
                            requester = %format_args!(
                                "{:02x}{:02x}{:02x}{:02x}{:02x}",
                                source[0], source[1], source[2], source[3], source[4]
                            ),
                            payload_len = verb_payload.len(),
                            packet_id,
                            error = %error,
                            "failed to decode NETWORK_CONFIG_REQUEST"
                        );
                    }
                }
            }
            Some(Verb::Nop) => {
                tracing::trace!(
                    target: "manytier",
                    event = "nop_received",
                    peer = %format_args!(
                        "{:02x}{:02x}{:02x}{:02x}{:02x}",
                        source[0], source[1], source[2], source[3], source[4]
                    ),
                    "received NOP"
                );
            }
            Some(Verb::Ack) => match AckPayload::deserialize(verb_payload) {
                Ok(ack) => {
                    tracing::debug!(
                        target: "manytier",
                        event = "ack_received",
                        peer = %format_args!(
                            "{:02x}{:02x}{:02x}{:02x}{:02x}",
                            source[0], source[1], source[2], source[3], source[4]
                        ),
                        bytes_acked = ack.bytes_acked,
                        "received ACK"
                    );
                }
                Err(e) => {
                    tracing::warn!(
                        target: "manytier",
                        event = "ack_decode_failed",
                        error = %e,
                        "failed to decode ACK"
                    );
                }
            },
            Some(Verb::QosMeasurement) => match QosMeasurementPayload::deserialize(verb_payload) {
                Ok(qos) => {
                    tracing::debug!(
                        target: "manytier",
                        event = "qos_received",
                        peer = %format_args!(
                            "{:02x}{:02x}{:02x}{:02x}{:02x}",
                            source[0], source[1], source[2], source[3], source[4]
                        ),
                        record_count = qos.records.len(),
                        "received QoS measurement"
                    );
                }
                Err(e) => {
                    tracing::warn!(
                        target: "manytier",
                        event = "qos_decode_failed",
                        error = %e,
                        "failed to decode QoS measurement"
                    );
                }
            },
            Some(Verb::UserMessage) => match UserMessagePayload::deserialize(verb_payload) {
                Ok(msg) => {
                    tracing::debug!(
                        target: "manytier",
                        event = "user_message_received",
                        peer = %format_args!(
                            "{:02x}{:02x}{:02x}{:02x}{:02x}",
                            source[0], source[1], source[2], source[3], source[4]
                        ),
                        type_id = msg.type_id,
                        data_len = msg.data.len(),
                        "received USER_MESSAGE"
                    );
                    self.actions.push(NodeAction::UserMessageReceived {
                        origin: source,
                        type_id: msg.type_id,
                        data: msg.data,
                    });
                }
                Err(e) => {
                    tracing::warn!(
                        target: "manytier",
                        event = "user_message_decode_failed",
                        error = %e,
                        "failed to decode USER_MESSAGE"
                    );
                }
            },
            Some(Verb::RemoteTrace) => match RemoteTracePayload::deserialize(verb_payload) {
                Ok(trace) => {
                    tracing::debug!(
                        target: "manytier",
                        event = "remote_trace_received",
                        peer = %format_args!(
                            "{:02x}{:02x}{:02x}{:02x}{:02x}",
                            source[0], source[1], source[2], source[3], source[4]
                        ),
                        data_len = trace.data.len(),
                        "received REMOTE_TRACE"
                    );
                    self.actions.push(NodeAction::RemoteTraceReceived {
                        origin: source,
                        data: trace.data,
                    });
                }
                Err(e) => {
                    tracing::warn!(
                        target: "manytier",
                        event = "remote_trace_decode_failed",
                        error = %e,
                        "failed to decode REMOTE_TRACE"
                    );
                }
            },
            Some(Verb::PathNegotiationRequest) => {
                match PathNegotiationRequestPayload::deserialize(verb_payload) {
                    Ok(pnr) => {
                        tracing::debug!(
                            target: "manytier",
                            event = "path_negotiation_received",
                            peer = %format_args!(
                                "{:02x}{:02x}{:02x}{:02x}{:02x}",
                                source[0], source[1], source[2], source[3], source[4]
                            ),
                            utility = pnr.utility,
                            "received PATH_NEGOTIATION_REQUEST"
                        );
                        self.actions.push(NodeAction::PathNegotiationReceived {
                            origin: source,
                            utility: pnr.utility,
                        });
                    }
                    Err(e) => {
                        tracing::warn!(
                            target: "manytier",
                            event = "path_negotiation_decode_failed",
                            error = %e,
                            "failed to decode PATH_NEGOTIATION_REQUEST"
                        );
                    }
                }
            }
            None => {
                tracing::trace!(
                    target: "manytier",
                    event = "unknown_verb",
                    verb_id,
                    "unknown verb ID"
                );
            }
        }
    }

    /// Attempt to dearmor (verify MAC + decrypt) a packet.
    ///
    /// Returns true if dearmoring succeeded.
    fn dearmor(&self, data: &mut [u8], source: &[u8; 5], cipher_suite: u8, verb_id: u8) -> bool {
        match cipher_suite {
            CIPHER_SUITE_C25519_POLY1305_NONE => {
                // Cipher suite 0: MAC only, no encryption.
                // For HELLO packets, we compute shared secret on the fly
                // from the identity in the packet. For now, we skip MAC
                // verification for incoming HELLOs (we'll verify after parsing).
                if verb_id == Verb::Hello.to_byte() {
                    return false; // Don't dearmor HELLOs; handle raw
                }
                if let Some(secret) = self.shared_secret_for_peer(source) {
                    return salsa::dearmor_packet(&secret, data).is_ok();
                }
                false
            }
            CIPHER_SUITE_C25519_POLY1305_SALSA2012 => {
                if let Some(secret) = self.shared_secret_for_peer(source) {
                    return salsa::dearmor_packet(&secret, data).is_ok();
                }
                false
            }
            CIPHER_SUITE_AES_GMAC_SIV => {
                if let Some((k0, k1)) = self.aes_keys_for_peer(source) {
                    let aad = build_aes_aad(data);
                    return aes_gmac_siv::dearmor_packet(&k0, &k1, data, &aad).unwrap_or(false);
                }
                false
            }
            _ => false,
        }
    }

    /// Handle an incoming HELLO packet.
    ///
    /// Parse HELLO payload, verify protocol version, compute shared secret,
    /// and send OK(HELLO) response.
    fn handle_hello(&mut self, data: &[u8], from: SocketAddr, now_ms: u64, packet_id: u64) {
        // Parse HELLO payload (after verb byte, offset 28)
        let payload_data = if data.len() > 28 { &data[28..] } else { return };
        let (hello, hello_len) = match HelloPayload::deserialize(payload_data) {
            Ok(h) => h,
            Err(_) => return,
        };

        // The header's source must be the address of the identity the HELLO
        // carries (ZeroTierOne node/IncomingPacket.cpp `_doHELLO` drops an
        // "identity/address mismatch"); otherwise a valid HELLO for one
        // identity could be replayed under another peer's address.
        let header_source = match PacketHeader::from_bytes(data) {
            Some(hdr) => hdr.source_address(),
            None => return,
        };
        if header_source != *hello.identity.address.as_bytes() {
            tracing::debug!(
                target: "manytier",
                event = "hello_source_mismatch",
                packet_id,
                "HELLO header source does not match the identity it carries: dropping"
            );
            return;
        }

        // Strict HELLO MAC verification using the DH-derived shared secret.
        // The DH key agreement between x25519_dalek and official ZeroTier C25519
        // produces byte-identical shared secrets (locked by the
        // cross_identity_hello_mac_verifies test); a HELLO whose Poly1305 MAC
        // does not verify is dropped unconditionally.
        if let Some(ref our_secret) = self.identity.secret {
            let shared_secret = zerotier_crypto::key_agreement::key_agree(
                &our_secret.dh,
                &x25519_dalek::PublicKey::from(hello.identity.public_key.dh),
            );
            if salsa::dearmor_packet(&shared_secret, &mut data.to_vec()).is_err() {
                tracing::debug!(
                    target: "manytier",
                    event = "hello_mac_mismatch",
                    packet_id,
                    "HELLO MAC does not match DH-derived key: dropping"
                );
                return;
            }
        } else {
            // No local secret means we cannot DH-verify; preserve prior behavior
            // and drop the HELLO to avoid adding an unverified peer.
            tracing::debug!(
                target: "manytier",
                event = "hello_no_local_secret",
                packet_id,
                "No local identity secret for DH; dropping HELLO"
            );
            return;
        }

        // Verify minimum protocol version
        if hello.protocol_version < ZT_PROTO_VERSION_MIN {
            return;
        }

        // The claimed address must be the PoW-derived address of the
        // claimed public key: otherwise a peer could pair any public key with
        // any address of its choosing, breaking address-uniqueness guarantees
        // (WHOIS answers, COM address binding, etc.) that a valid MAC alone
        // does not establish. Validation is memory-hard, so as in ZeroTier One
        // it runs only for an identity not already held for that address.
        if !self.identity_already_validated(&hello.identity) && !hello.identity.validate_address() {
            tracing::debug!(
                target: "manytier",
                event = "hello_address_validation_failed",
                packet_id,
                "HELLO identity address does not match its public key: dropping"
            );
            return;
        }

        let source_addr_bytes = *hello.identity.address.as_bytes();

        // Add or update the peer
        let peer_public_key = hello.identity.public_key.clone();
        if self.topology.get_peer(&source_addr_bytes).is_none() {
            self.topology.add_peer(Identity {
                address: hello.identity.address,
                public_key: peer_public_key.clone(),
                secret: None,
            });
        }

        // Compute shared secret for this peer
        if let Some(ref our_secret) = self.identity.secret {
            let their_dh_pubkey = x25519_dalek::PublicKey::from(peer_public_key.dh);
            let shared_secret =
                zerotier_crypto::key_agreement::key_agree(&our_secret.dh, &their_dh_pubkey);

            // Update peer state
            if let Some(peer) = self.topology.get_peer_mut(&source_addr_bytes) {
                peer.add_path(from, Self::arrived_directly(data), now_ms);
                peer.state = PeerState::new_active(shared_secret, 0, now_ms, now_ms);
            }
            if Self::arrived_directly(data) {
                self.trusted_paths.insert(from, now_ms);
            }

            tracing::info!(
                target: "manytier",
                event = "hello_accepted",
                peer = %format_args!("{:02x}{:02x}{:02x}{:02x}{:02x}",
                    source_addr_bytes[0], source_addr_bytes[1], source_addr_bytes[2],
                    source_addr_bytes[3], source_addr_bytes[4]),
                "HELLO accepted"
            );

            // Newer versions of the worlds the sender listed, if we have them
            // (ZeroTierOne _doHELLO); the list is encrypted with cryptField.
            let mut listed = data.to_vec();
            let worlds_at = 28 + hello_len;
            let listed_worlds = if worlds_at < listed.len()
                && salsa::crypt_packet_field(
                    &shared_secret,
                    &mut listed,
                    worlds_at,
                    data.len() - worlds_at,
                )
                .is_ok()
            {
                deserialize_hello_worlds(&listed[worlds_at..])
            } else {
                Vec::new()
            };
            let worlds = self.world_updates_for(
                hello.planet_world_id,
                hello.planet_world_timestamp,
                &listed_worlds,
            );

            // Build and send OK(HELLO) response
            let reply_id = self.allocate_packet_id();
            let mut buf = vec![0u8; 128 + worlds.len()];
            if let Ok(len) = RootManager::build_ok_hello(
                &self.identity,
                &source_addr_bytes,
                packet_id,
                hello.timestamp,
                &shared_secret,
                reply_id,
                false,
                Some(from),
                &worlds,
                &mut buf,
            ) {
                self.actions.push(NodeAction::SendTo {
                    data: buf[..len].to_vec(),
                    address: from,
                });
            }
        }
    }

    /// Handle an incoming OK packet.
    ///
    /// OK(HELLO): compute latency from timestamp echo, establish peer session.
    /// OK(WHOIS): add learned identities to topology.
    fn handle_ok(&mut self, data: &[u8], from: SocketAddr, now_ms: u64) {
        let direct = Self::arrived_directly(data);
        let data_header = data;
        let payload_data = if data.len() > 28 { &data[28..] } else { return };
        let ok = match OkPayload::deserialize(payload_data) {
            Ok(o) => o,
            Err(_) => return,
        };
        // An OK must answer something we asked (ZeroTierOne _doOK checks
        // expectingReplyTo); unsolicited ones could reset sessions, plant
        // identities or inject configs.
        if !self.expecting_reply_to(ok.in_re_packet_id) {
            tracing::debug!(
                target: "manytier",
                event = "unsolicited_ok_dropped",
                in_re_verb = ?ok.in_re_verb,
                in_re_packet_id = ok.in_re_packet_id,
                "OK does not answer a request we sent: dropping"
            );
            return;
        }
        let Some(ok_source) = PacketHeader::from_bytes(data_header).map(|h| h.source_address())
        else {
            return;
        };

        match ok.sub_payload {
            OkSubPayload::Hello {
                timestamp_echo,
                external_address,
                worlds,
                ..
            } => {
                // Planet and moon updates, only from their roots
                // (Topology::shouldAcceptWorldUpdateFrom).
                if !worlds.is_empty() && self.topology.accepts_world_updates_from(&ok_source) {
                    self.apply_world_updates(&worlds);
                }

                // Compute latency from timestamp echo
                let latency_ms = now_ms.saturating_sub(timestamp_echo) as u32;

                // Where the responder saw our HELLO come from, recorded only
                // for direct replies (ZeroTierOne _doOK -> SelfAwareness::iam).
                if direct {
                    if let Some(surface) = external_address.and_then(|a| a.to_socket_addr()) {
                        if same_reportable_scope(surface.ip(), from.ip()) {
                            self.external_surfaces.insert(from, (surface, now_ms));
                        }
                    }
                }

                // Find the peer by source address from packet header
                let source = {
                    match PacketHeader::from_bytes(data) {
                        Some(hdr) => hdr.source_address(),
                        None => return,
                    }
                };

                if let Some(peer) = self.topology.get_peer_mut(&source) {
                    // Establish session if not already active
                    if let Some(ref our_secret) = self.identity.secret {
                        let their_dh = x25519_dalek::PublicKey::from(peer.identity.public_key.dh);
                        let shared_secret =
                            zerotier_crypto::key_agreement::key_agree(&our_secret.dh, &their_dh);
                        peer.state =
                            PeerState::new_active(shared_secret, latency_ms, now_ms, now_ms);
                    }
                    peer.add_path(from, direct, now_ms);

                    tracing::info!(
                        target: "manytier",
                        event = "peer_session_established",
                        peer = %format_args!("{:02x}{:02x}{:02x}{:02x}{:02x}",
                            source[0], source[1], source[2], source[3], source[4]),
                        latency_ms = latency_ms,
                        "session established"
                    );

                    // Update path latency
                    if let Some(path) = peer.paths.iter_mut().find(|p| p.address == from) {
                        path.latency_ms = latency_ms;
                    }
                }
            }
            OkSubPayload::Whois { identities } => {
                // WHOIS goes to roots, and only their answers are trusted
                // (upstream requires the peer to be upstream).
                if !self.topology.roots.contains(&ok_source) {
                    return;
                }
                // Add learned identities to topology and initiate HELLO
                for id in identities {
                    if !self.identity_already_validated(&id) && !id.validate_address() {
                        tracing::debug!(
                            target: "manytier",
                            event = "whois_address_validation_failed",
                            "WHOIS-resolved identity address does not match its public key: dropping"
                        );
                        continue;
                    }
                    let addr_bytes = *id.address.as_bytes();
                    tracing::info!(
                        target: "manytier",
                        event = "whois_resolved",
                        address = %format_args!("{:02x}{:02x}{:02x}{:02x}{:02x}",
                            addr_bytes[0], addr_bytes[1], addr_bytes[2],
                            addr_bytes[3], addr_bytes[4]),
                        "WHOIS resolved"
                    );
                    self.topology.add_peer(id);
                    self.topology.pending_whois.remove(&addr_bytes);

                    // Send HELLO to newly discovered peer via root relay
                    for root_addr in &self.topology.roots.clone() {
                        if let Some(root_peer) = self.topology.get_peer(root_addr) {
                            if let Some(path) = root_peer.best_path(now_ms) {
                                let root_phys = path.address;
                                let hello_secret = self
                                    .shared_secret_for_peer(&addr_bytes)
                                    .unwrap_or([0u8; 48]);
                                // See ZeroTierOne 1.14.2 node/Peer.cpp:430-431
                                let planet_id = self
                                    .topology
                                    .planet
                                    .as_ref()
                                    .map(|p| p.id)
                                    .unwrap_or(zerotier_protocol::constants::WORLD_ID_EARTH);
                                let planet_ts = self
                                    .topology
                                    .planet
                                    .as_ref()
                                    .map(|p| p.timestamp)
                                    .unwrap_or(0);
                                let packet_id = self.allocate_request_id();
                                let mut hello_buf = [0u8; 512];
                                if let Ok((len, _)) = RootManager::build_hello(
                                    &self.identity,
                                    &addr_bytes,
                                    root_phys,
                                    now_ms,
                                    packet_id,
                                    &hello_secret,
                                    &mut hello_buf,
                                    planet_id,
                                    planet_ts,
                                    &self.hello_worlds(),
                                ) {
                                    self.actions.push(NodeAction::SendTo {
                                        data: hello_buf[..len].to_vec(),
                                        address: root_phys,
                                    });
                                }
                                break;
                            }
                        }
                    }

                    self.replay_pending_encrypted_packets_for(&addr_bytes, now_ms);
                }
            }
            OkSubPayload::Generic { data } => {
                if ok.in_re_verb == Verb::MulticastGather {
                    self.handle_multicast_gather_ok(ok.in_re_packet_id, &data, now_ms);
                } else if ok.in_re_verb == Verb::NetworkConfigRequest {
                    // See ZeroTierOne 1.14.2 node/IncomingPacket.cpp:645-649.
                    // Official controllers return config chunks as
                    // OK(NETWORK_CONFIG_REQUEST), not only as VERB_NETWORK_CONFIG.
                    // As for NETWORK_CONFIG, only the network's structural
                    // controller may supply a config.
                    if let Ok(nc) = NetworkConfigPayload::deserialize(&data) {
                        let source = match PacketHeader::from_bytes(data_header) {
                            Some(hdr) => hdr.source_address(),
                            None => return,
                        };
                        if source != controller_address_from_network_id(nc.network_id) {
                            tracing::warn!(
                                target: "manytier",
                                event = "network_config_from_non_controller_rejected",
                                network_id = %format_args!("{:016x}", nc.network_id),
                                source = %format_args!("{:02x}{:02x}{:02x}{:02x}{:02x}",
                                    source[0], source[1], source[2], source[3], source[4]),
                                "OK(NETWORK_CONFIG_REQUEST) from a non-controller peer: dropping"
                            );
                            return;
                        }
                        self.apply_received_network_config(nc);
                    }
                }
            }
        }
    }

    /// Handle an incoming ERROR packet.
    /// ERROR is not gated on an outstanding request (ZeroTierOne
    /// node/IncomingPacket.cpp `_doERROR`); each code is trusted only from
    /// the peer it can legitimately come from.
    fn handle_error(&mut self, data: &[u8], from: SocketAddr, now_ms: u64) {
        use zerotier_protocol::verbs::error::{ErrorCode, ErrorPayload};

        let payload_data = if data.len() > 28 { &data[28..] } else { return };
        let Some(source) = PacketHeader::from_bytes(data).map(|hdr| hdr.source_address()) else {
            return;
        };
        let error = match ErrorPayload::deserialize(payload_data) {
            Ok(e) => e,
            Err(_) => return,
        };
        tracing::warn!(
            target: "manytier",
            event = "protocol_error_received",
            from = %from,
            in_re_verb = ?error.in_re_verb,
            in_re_packet_id = error.in_re_packet_id,
            error_code = ?error.error_code,
            "received ERROR verb from peer"
        );
        let Some(network_id) = error
            .payload
            .get(..8)
            .and_then(|bytes| <[u8; 8]>::try_from(bytes).ok())
            .map(u64::from_be_bytes)
        else {
            return;
        };

        let failure = match error.error_code {
            ErrorCode::NeedMembershipCertificate => {
                let push = self.credentials_packets(
                    network_id,
                    &source,
                    now_ms,
                    ZT_PEER_CREDENTIALS_REQUEST_RATE_LIMIT,
                );
                self.actions.extend(push);
                return;
            }
            ErrorCode::ObjectNotFound | ErrorCode::UnsupportedOperation => ConfigFailure::NotFound,
            ErrorCode::NetworkAccessDenied => ConfigFailure::AccessDenied,
            ErrorCode::NetworkAuthenticationRequired => ConfigFailure::AuthenticationRequired,
            _ => return,
        };
        // Only the network's controller can refuse us a config, and only in
        // reply to a config request (access denied is not tied to a verb
        // upstream either).
        let about_config_request = error.in_re_verb == Verb::NetworkConfigRequest
            || matches!(
                error.error_code,
                ErrorCode::NetworkAccessDenied | ErrorCode::NetworkAuthenticationRequired
            );
        if !about_config_request || source != controller_address_from_network_id(network_id) {
            return;
        }
        if let Some(net) = self.find_network_mut(network_id) {
            net.config_failure = failure;
        }
    }

    /// The signing key of `network_id`'s controller: ours when we are the
    /// controller, else the one in the controller's identity, if we have it.
    pub(crate) fn controller_verifying_key(
        &self,
        network_id: u64,
    ) -> Option<ed25519_dalek::VerifyingKey> {
        let controller = controller_address_from_network_id(network_id);
        let public_key = if &controller == self.identity.address.as_bytes() {
            &self.identity.public_key
        } else {
            &self.topology.get_peer(&controller)?.identity.public_key
        };
        ed25519_dalek::VerifyingKey::from_bytes(&public_key.signing).ok()
    }

    /// File the tags and capabilities from a NETWORK_CREDENTIALS under the
    /// member each was issued to, as ZeroTierOne's Network::addCredential
    /// does, verified against the network controller's key. Networks whose
    /// config carried no rules ignore them.
    fn add_peer_tags_and_capabilities(&mut self, sections: &[u8]) {
        let Ok((capabilities, tags)) =
            crate::controller::rules::deserialize_credential_sections(sections)
        else {
            return;
        };
        let controller_key =
            |node: &Self, network_id: u64| node.controller_verifying_key(network_id);
        for tag in tags {
            let Some(key) = controller_key(self, tag.network_id) else {
                continue;
            };
            if let Some(net) = self.find_network_mut(tag.network_id) {
                if let Some(rules) = &net.rules {
                    let member = tag.issued_to;
                    net.peer_credentials
                        .entry(member)
                        .or_default()
                        .add_tag(rules, tag, &key);
                }
            }
        }
        for capability in capabilities {
            let Some(key) = controller_key(self, capability.network_id) else {
                continue;
            };
            if let Some(net) = self.find_network_mut(capability.network_id) {
                if let Some(rules) = &net.rules {
                    let member = capability.issued_to();
                    net.peer_credentials
                        .entry(member)
                        .or_default()
                        .add_capability(rules, capability, &key);
                }
            }
        }
    }

    /// NETWORK_CREDENTIALS carrying our COM, capabilities and tags for
    /// `network_id`, addressed to `peer`, unless we pushed them within
    /// `min_interval_ms` (and no newer config arrived since). Mirrors
    /// ZeroTierOne's `Network::pushCredentialsIfNeeded` /
    /// `peerRequestedCredentials`; what does not fit one packet goes on in
    /// further packets without the COM, as `Membership::pushCredentials`
    /// sends it.
    pub(crate) fn credentials_packets(
        &mut self,
        network_id: u64,
        peer: &[u8; 5],
        now_ms: u64,
        min_interval_ms: u64,
    ) -> Vec<NodeAction> {
        let Some(net) = self.find_network(network_id) else {
            return Vec::new();
        };
        let Some(com) = net.our_com.clone() else {
            return Vec::new();
        };
        if let Some(last) = net.credentials_pushed.get(peer) {
            if now_ms.saturating_sub(*last) <= min_interval_ms {
                return Vec::new();
            }
        }
        let sections = match &net.rules {
            Some(rules) => credential_sections(&rules.capabilities, &rules.tags),
            None => vec![NetworkCredentialsPayload::sections_from(0, &[], 0, &[])],
        };
        let (Some(secret), Some(address)) = (
            self.shared_secret_for_peer(peer),
            self.topology
                .get_peer(peer)
                .and_then(|peer| peer.best_path(now_ms))
                .map(|path| path.address),
        ) else {
            return Vec::new();
        };

        let our_address = *self.identity.address.as_bytes();
        let mut actions = Vec::new();
        let mut com = Some(com);
        for sections in sections {
            let payload = NetworkCredentialsPayload {
                coms: com.take().into_iter().collect(),
                sections,
            };
            let mut buf = vec![0u8; 1024 + payload.sections.len()];
            let len = payload.serialize(&mut buf);
            let packet_id = self.allocate_packet_id();
            let Some(packet) = crate::vl2::build_encrypted_verb_packet(
                packet_id,
                &our_address,
                peer,
                Verb::NetworkCredentials,
                &buf[..len],
                &secret,
            ) else {
                continue;
            };
            for data in fragment_packet(&packet, ZT_DEFAULT_PHYSMTU).unwrap_or_default() {
                actions.push(NodeAction::SendTo { data, address });
            }
        }
        if let Some(net) = self.find_network_mut(network_id) {
            net.credentials_pushed.insert(*peer, now_ms);
        }
        actions
    }

    /// Push our credentials before sending `peer` its first frame, and again
    /// once ZT_PEER_ACTIVITY_TIMEOUT has passed.
    pub(crate) fn credentials_if_needed(
        &mut self,
        network_id: u64,
        peer: &[u8; 5],
        now_ms: u64,
    ) -> Vec<NodeAction> {
        self.credentials_packets(network_id, peer, now_ms, ZT_PEER_ACTIVITY_TIMEOUT)
    }

    /// Ask `peer` for its credentials after dropping a frame it sent us
    /// without a valid COM (ZeroTierOne `_sendErrorNeedCredentials`).
    pub(crate) fn request_credentials(
        &mut self,
        peer: &[u8; 5],
        in_re_verb: Verb,
        in_re_packet_id: u64,
        network_id: u64,
        from: SocketAddr,
        now_ms: u64,
    ) {
        use zerotier_protocol::verbs::error::{ErrorCode, ErrorPayload};

        let Some(secret) = self.shared_secret_for_peer(peer) else {
            return;
        };
        let allowed = self
            .topology
            .get_peer_mut(peer)
            .is_some_and(|p| p.rate_gate_credentials_request(now_ms));
        if !allowed {
            return;
        }
        let error = ErrorPayload {
            in_re_verb,
            in_re_packet_id,
            error_code: ErrorCode::NeedMembershipCertificate,
            payload: network_id.to_be_bytes().to_vec(),
        };
        let mut buf = [0u8; 32];
        let len = error.serialize(&mut buf);
        let packet_id = self.allocate_packet_id();
        let our_address = *self.identity.address.as_bytes();
        if let Some(packet) = crate::vl2::build_encrypted_verb_packet(
            packet_id,
            &our_address,
            peer,
            Verb::Error,
            &buf[..len],
            &secret,
        ) {
            self.actions.push(NodeAction::SendTo {
                data: packet,
                address: from,
            });
        }
    }

    /// Handle an incoming WHOIS request.
    ///
    /// For addresses we know: send OK(WHOIS) with their identities.
    /// For unknown addresses: emit WhoisNeeded for the caller to resolve.
    fn handle_whois(&mut self, data: &[u8], from: SocketAddr, now_ms: u64) {
        let payload_data = if data.len() > 28 { &data[28..] } else { return };
        let whois = match WhoisRequest::deserialize(payload_data) {
            Ok(w) => w,
            Err(_) => return,
        };

        // Extract packet header info for the response
        let source = {
            let mut s = [0u8; 5];
            if data.len() >= 18 {
                s.copy_from_slice(&data[13..18]);
            }
            s
        };
        let in_re_packet_id = if data.len() >= 8 {
            u64::from_be_bytes(data[0..8].try_into().unwrap_or([0; 8]))
        } else {
            0
        };
        let am_root = self
            .topology
            .roots
            .contains(self.identity.address.as_bytes());
        if !am_root
            && !self
                .topology
                .get_peer_mut(&source)
                .is_some_and(|peer| peer.rate_gate_inbound_whois_request(now_ms))
        {
            return;
        }

        let mut known_identities = Vec::new();
        let mut unknown = Vec::new();

        for addr in &whois.addresses {
            // See ZeroTierOne 1.14.2 node/Topology.cpp:116-123.
            if *addr == *self.identity.address.as_bytes() {
                let mut public_id = self.identity.clone();
                public_id.secret = None;
                known_identities.push(public_id);
            } else if let Some(peer) = self.topology.get_peer(addr) {
                // Re-parse as public-only identity (Identity doesn't impl Clone)
                if let Ok(public_id) = Identity::parse(&peer.identity.to_public_string()) {
                    known_identities.push(public_id);
                }
            } else {
                unknown.push(*addr);
            }
        }

        // Send OK(WHOIS) for known identities
        if !known_identities.is_empty() && self.topology.get_peer(&source).is_some() {
            if let Some(secret) = self.shared_secret_for_peer(&source) {
                let ok = zerotier_protocol::verbs::ok::OkPayload {
                    in_re_verb: zerotier_protocol::verb::Verb::Whois,
                    in_re_packet_id,
                    sub_payload: zerotier_protocol::verbs::ok::OkSubPayload::Whois {
                        identities: known_identities,
                    },
                };

                let mut buf = [0u8; 2048];
                buf[0..8].copy_from_slice(&now_ms.to_be_bytes());
                buf[8..13].copy_from_slice(&source);
                buf[13..18].copy_from_slice(self.identity.address.as_bytes());
                buf[18] = CIPHER_SUITE_C25519_POLY1305_SALSA2012 << 3;
                buf[19..27].copy_from_slice(&[0u8; 8]);
                buf[27] = zerotier_protocol::verb::Verb::Ok.to_byte();

                if let Ok(payload_len) = ok.serialize(&mut buf[28..]) {
                    let total_len = 28 + payload_len;
                    if salsa::armor_packet(&secret, &mut buf[..total_len], true).is_ok() {
                        self.actions.push(NodeAction::SendTo {
                            data: buf[..total_len].to_vec(),
                            address: from,
                        });
                    }
                }
            }
        }

        if !unknown.is_empty() {
            self.actions
                .push(NodeAction::WhoisNeeded { addresses: unknown });
        }
    }

    /// Handle an incoming RENDEZVOUS packet (NAT hole-punching).
    ///
    /// The root server tells us to send a HELLO to a specific address to
    /// initiate a direct connection with another peer.
    fn handle_echo(&mut self, data: &[u8], from: SocketAddr, now_ms: u64, packet_id: u64) {
        let payload_data = if data.len() > 28 { &data[28..] } else { return };
        // Just echo the payload back in an OK(ECHO)
        let our_addr = *self.identity.address.as_bytes();
        let source = match PacketHeader::from_bytes(data) {
            Some(hdr) => hdr.source_address(),
            None => return,
        };
        // One answer per path per ZT_PEER_GENERAL_RATE_LIMIT / 6, as
        // ZeroTierOne's Path::rateGateEchoRequest, so ECHO cannot be used to
        // reflect traffic.
        let allowed = self
            .topology
            .get_peer_mut(&source)
            .and_then(|peer| peer.paths.iter_mut().find(|path| path.address == from))
            .is_some_and(|path| path.rate_gate_echo_request(now_ms));
        if !allowed {
            return;
        }

        if self.identity.secret.is_some() {
            if let Some(shared_secret) = self.shared_secret_for_peer(&source) {
                let ok = zerotier_protocol::verbs::ok::OkPayload {
                    in_re_verb: Verb::Echo,
                    in_re_packet_id: packet_id,
                    sub_payload: zerotier_protocol::verbs::ok::OkSubPayload::Generic {
                        data: payload_data.to_vec(),
                    },
                };

                let mut buf = [0u8; 2048];
                buf[0..8].copy_from_slice(&self.allocate_packet_id().to_be_bytes());
                buf[8..13].copy_from_slice(&source);
                buf[13..18].copy_from_slice(&our_addr);
                buf[18] = (zerotier_protocol::constants::CIPHER_SUITE_C25519_POLY1305_SALSA2012
                    << 3)
                    | 0x01;
                buf[19..27].copy_from_slice(&[0u8; 8]);
                buf[27] = Verb::Ok.to_byte();

                if let Ok(payload_len) = ok.serialize(&mut buf[28..]) {
                    let total = 28 + payload_len;
                    if salsa::armor_packet(&shared_secret, &mut buf[..total], true).is_ok() {
                        self.actions.push(NodeAction::SendTo {
                            data: buf[..total].to_vec(),
                            address: from,
                        });
                    }
                }
            }
        }
    }

    fn handle_push_direct_paths(&mut self, data: &[u8], from: SocketAddr, now_ms: u64) {
        let payload_data = if data.len() > 28 { &data[28..] } else { return };
        let push = match zerotier_protocol::verbs::push_direct::PushDirectPathsPayload::deserialize(
            payload_data,
        ) {
            Ok(p) => p,
            Err(_) => return,
        };

        let source = match PacketHeader::from_bytes(data) {
            Some(hdr) => hdr.source_address(),
            None => return,
        };

        tracing::info!(
            target: "manytier",
            event = "push_direct_paths_received",
            peer = %format_args!("{:02x}{:02x}{:02x}{:02x}{:02x}",
                source[0], source[1], source[2], source[3], source[4]),
            num_paths = push.paths.len(),
            "PUSH_DIRECT_PATHS received"
        );

        // Probe pushed endpoints with HELLO; a path is recorded only when the
        // peer answers on it. A peer may only make us probe a bounded number
        // of endpoints per window, and never ones we must not send ZeroTier
        // traffic to (ZeroTierOne node/IncomingPacket.cpp
        // `_doPUSH_DIRECT_PATHS`, node/Node.cpp
        // `shouldUsePathForZeroTierTraffic`).
        let direct = Self::arrived_directly(data);
        let Some(peer) = self.topology.get_peer_mut(&source) else {
            return;
        };
        if !peer.rate_gate_push_direct_paths(now_ms) {
            tracing::debug!(
                target: "manytier",
                event = "push_direct_paths_rate_limited",
                "ignoring PUSH_DIRECT_PATHS burst"
            );
            return;
        }
        peer.add_path(from, direct, now_ms);
        let known: Vec<SocketAddr> = peer
            .paths
            .iter()
            .filter(|path| path.is_alive(now_ms))
            .map(|path| path.address)
            .collect();
        let probes: Vec<SocketAddr> = push
            .paths
            .into_iter()
            .filter(|path| path.flags & PUSH_DIRECT_PATHS_FLAG_FORGET_PATH == 0)
            .filter_map(|path| path.address.to_socket_addr())
            .filter(|addr| *addr != from && !known.contains(addr))
            .filter(|addr| self.should_use_path_for_zerotier_traffic(addr))
            .take(MAX_LOCAL_ADDRESSES)
            .collect();
        for target in probes {
            self.send_probe_hello(&source, target, now_ms, "probing pushed direct path");
        }
    }

    /// Is `addr` an endpoint ZeroTier traffic may be sent to? Rejects
    /// unspecified, loopback, multicast and link-local addresses, port 0,
    /// and anything inside a joined network's managed address space, which
    /// would send our own transport traffic into the virtual network.
    fn should_use_path_for_zerotier_traffic(&self, addr: &SocketAddr) -> bool {
        if addr.port() == 0 {
            return false;
        }
        let ip = addr.ip();
        let generic_ok = match ip {
            IpAddr::V4(v4) => {
                !v4.is_unspecified()
                    && !v4.is_loopback()
                    && !v4.is_multicast()
                    && !v4.is_broadcast()
                    && !v4.is_link_local()
            }
            IpAddr::V6(v6) => {
                !v6.is_unspecified()
                    && !v6.is_loopback()
                    && !v6.is_multicast()
                    && (v6.segments()[0] & 0xffc0) != 0xfe80
            }
        };
        generic_ok && !self.networks.iter().any(|net| net.covers_ip(ip))
    }

    fn handle_network_config(&mut self, data: &[u8], _from: SocketAddr, _now_ms: u64) {
        let source = match PacketHeader::from_bytes(data) {
            Some(hdr) => hdr.source_address(),
            None => return,
        };
        let payload_data = if data.len() > 28 { &data[28..] } else { return };
        if let Ok(nc) = NetworkConfigPayload::deserialize(payload_data) {
            // Reject configs from anyone but the network's structural controller
            // (upstream ZeroTier derives the controller's address from the top 40
            // bits of the network ID). Without this check, any peer with an
            // established session could push a spoofed NETWORK_CONFIG for any
            // network this node has joined.
            if source != controller_address_from_network_id(nc.network_id) {
                tracing::warn!(
                    target: "manytier",
                    event = "network_config_from_non_controller_rejected",
                    network_id = %format_args!("{:016x}", nc.network_id),
                    source = %format_args!("{:02x}{:02x}{:02x}{:02x}{:02x}",
                        source[0], source[1], source[2], source[3], source[4]),
                    "NETWORK_CONFIG sender does not match the network's controller address"
                );
                return;
            }
            self.apply_received_network_config(nc);
        }
    }

    /// Apply a config our own controller issued us for a network it hosts,
    /// in answer to a [`NodeAction::NetworkConfigRequested`] whose requester
    /// is this node.
    pub fn apply_local_network_config(&mut self, network_id: u64, dict_data: Vec<u8>) {
        self.apply_received_network_config(NetworkConfigPayload {
            network_id,
            dict_data,
            flags: None,
            config_update_id: None,
            total_length: None,
            chunk_index: None,
            signature_type: None,
            signature: None,
        });
    }

    /// Record that our own controller refused us a config for `network_id`,
    /// as an ERROR from a remote controller would.
    pub fn local_network_config_failed(&mut self, network_id: u64, failure: ConfigFailure) {
        if let Some(net) = self.find_network_mut(network_id) {
            net.config_failure = failure;
        }
    }

    fn apply_received_network_config(&mut self, nc: NetworkConfigPayload) {
        if self.find_network(nc.network_id).is_none() {
            return;
        }
        let Some(nc) = self.assemble_network_config(nc) else {
            return;
        };
        let advertised_mtu = network_mtu_from_dict_data(&nc.dict_data);
        tracing::info!(
            target: "manytier",
            event = "network_config_received",
            network_id = %format_args!("{:016x}", nc.network_id),
            dict_len = nc.dict_data.len(),
            mtu = advertised_mtu,
            "NETWORK_CONFIG received"
        );
        self.apply_network_config(nc.network_id, &nc.dict_data);
        let dict = Dictionary::deserialize(&nc.dict_data).ok();
        let broadcast_enabled = dict
            .as_ref()
            .and_then(|dict| dict.get_hex_u64("f"))
            .is_some_and(|flags| flags & NETWORK_CONFIG_FLAG_ENABLE_BROADCAST != 0);
        let multicast_limit = dict
            .as_ref()
            .and_then(|dict| dict.get_hex_u64("ml"))
            .and_then(|limit| u32::try_from(limit).ok())
            .unwrap_or(crate::network::DEFAULT_MULTICAST_LIMIT);
        // Upstream reads rules only from version 6 configs on; its legacy
        // reader accepts everything on older ones.
        let rules = dict.as_ref().map(|dict| {
            if dict.get_hex_u64("v").unwrap_or(0) < 6 {
                Ok(None)
            } else {
                crate::filter::NetworkRules::from_dictionary(dict).map(Some)
            }
        });
        if let Some(net) = self.find_network_mut(nc.network_id) {
            net.pending_config_request = false;
            net.config_failure = ConfigFailure::None;
            net.credentials_pushed.clear();
            net.broadcast_enabled = broadcast_enabled;
            net.multicast_limit = multicast_limit;
            match rules {
                Some(Ok(rules)) => {
                    match &rules {
                        Some(rules) => net
                            .peer_credentials
                            .values_mut()
                            .for_each(|credentials| credentials.clean(rules)),
                        None => net.peer_credentials.clear(),
                    }
                    net.rules = rules;
                }
                // Upstream rejects a config whose rules do not parse; keep
                // filtering with the last good ones.
                Some(Err(error)) => tracing::warn!(
                    target: "manytier",
                    event = "network_rules_rejected",
                    network_id = %format_args!("{:016x}", nc.network_id),
                    error = ?error,
                    "network config rules did not parse; keeping the previous rules"
                ),
                None => {}
            }
        }
        self.refresh_multicast_groups(nc.network_id);
        self.actions.push(NodeAction::NetworkConfigured {
            network_id: nc.network_id,
            dict_data: nc.dict_data,
        });
    }

    fn assemble_network_config(
        &mut self,
        nc: NetworkConfigPayload,
    ) -> Option<NetworkConfigPayload> {
        let (config_update_id, total_length, chunk_index) =
            match (nc.config_update_id, nc.total_length, nc.chunk_index) {
                (None, None, None) => return Some(nc),
                (Some(config_update_id), Some(total_length), Some(chunk_index)) => (
                    config_update_id,
                    total_length as usize,
                    chunk_index as usize,
                ),
                _ => {
                    tracing::warn!(
                        target: "manytier",
                        event = "network_config_chunk_metadata_incomplete",
                        network_id = %format_args!("{:016x}", nc.network_id),
                        has_flags = nc.flags.is_some(),
                        has_config_update_id = nc.config_update_id.is_some(),
                        has_total_length = nc.total_length.is_some(),
                        has_chunk_index = nc.chunk_index.is_some(),
                        has_signature_type = nc.signature_type.is_some(),
                        has_signature = nc.signature.is_some(),
                        "NETWORK_CONFIG chunk metadata was incomplete"
                    );
                    return None;
                }
            };

        let chunk_len = nc.dict_data.len();
        let Some(chunk_end) = chunk_index.checked_add(chunk_len) else {
            tracing::warn!(
                target: "manytier",
                event = "network_config_chunk_out_of_bounds",
                network_id = %format_args!("{:016x}", nc.network_id),
                chunk_index,
                chunk_len,
                total_length,
                "NETWORK_CONFIG chunk offset overflowed"
            );
            return None;
        };
        if total_length == 0 || chunk_end > total_length {
            tracing::warn!(
                target: "manytier",
                event = "network_config_chunk_out_of_bounds",
                network_id = %format_args!("{:016x}", nc.network_id),
                chunk_index,
                chunk_len,
                total_length,
                "NETWORK_CONFIG chunk exceeded assembled dictionary bounds"
            );
            return None;
        }
        if total_length > ZT_MAX_NETWORK_CONFIG_SIZE {
            tracing::warn!(
                target: "manytier",
                event = "network_config_total_length_rejected",
                network_id = %format_args!("{:016x}", nc.network_id),
                total_length,
                max_allowed = ZT_MAX_NETWORK_CONFIG_SIZE,
                "NETWORK_CONFIG declared total_length exceeds the maximum allowed size"
            );
            return None;
        }

        let pending_index = match self.pending_network_configs.iter().position(|pending| {
            pending.network_id == nc.network_id && pending.config_update_id == config_update_id
        }) {
            Some(index) => {
                if self.pending_network_configs[index].total_length != total_length {
                    self.pending_network_configs.swap_remove(index);
                    self.pending_network_configs.push(PendingNetworkConfig::new(
                        nc.network_id,
                        config_update_id,
                        total_length,
                    ));
                    self.pending_network_configs.len() - 1
                } else {
                    index
                }
            }
            None => {
                self.pending_network_configs
                    .retain(|pending| pending.network_id != nc.network_id);
                self.pending_network_configs.push(PendingNetworkConfig::new(
                    nc.network_id,
                    config_update_id,
                    total_length,
                ));
                self.pending_network_configs.len() - 1
            }
        };

        {
            let pending = &mut self.pending_network_configs[pending_index];
            pending.ingest(chunk_index, &nc.dict_data);
            tracing::info!(
                target: "manytier",
                event = "network_config_chunk_received",
                network_id = %format_args!("{:016x}", nc.network_id),
                config_update_id = %format_args!("{:016x}", config_update_id),
                chunk_index,
                chunk_len,
                total_length,
                received_bytes = pending.received_bytes,
                "NETWORK_CONFIG chunk received"
            );
            if !pending.is_complete() {
                return None;
            }
        }

        let pending = self.pending_network_configs.swap_remove(pending_index);
        tracing::info!(
            target: "manytier",
            event = "network_config_assembled",
            network_id = %format_args!("{:016x}", pending.network_id),
            config_update_id = %format_args!("{:016x}", pending.config_update_id),
            dict_len = pending.data.len(),
            "assembled complete NETWORK_CONFIG dictionary"
        );

        Some(NetworkConfigPayload {
            network_id: nc.network_id,
            dict_data: pending.data,
            flags: nc.flags,
            config_update_id: Some(config_update_id),
            total_length: Some(total_length as u32),
            chunk_index: Some(0),
            signature_type: nc.signature_type,
            signature: None,
        })
    }

    /// NETWORK_CREDENTIALS carries the *sender's* credentials (ZeroTierOne
    /// node/IncomingPacket.cpp `_doNETWORK_CREDENTIALS` adds them to that
    /// peer's membership). Each COM issued to the sender for a network we
    /// have joined is recorded as that peer's COM; it is verified against the
    /// controller's key when the peer's frames are gated.
    fn handle_network_credentials(&mut self, data: &[u8], _from: SocketAddr, now_ms: u64) {
        let payload_data = if data.len() > 28 { &data[28..] } else { return };
        let source = match PacketHeader::from_bytes(data) {
            Some(hdr) => hdr.source_address(),
            None => return,
        };
        let allowed = self
            .topology
            .get_peer_mut(&source)
            .is_some_and(|peer| peer.rate_gate_credentials_received(now_ms));
        if !allowed {
            return;
        }
        let Ok(creds) = NetworkCredentialsPayload::deserialize(payload_data) else {
            return;
        };
        tracing::info!(
            target: "manytier",
            event = "network_credentials_received",
            peer = %format_args!("{:02x}{:02x}{:02x}{:02x}{:02x}",
                source[0], source[1], source[2], source[3], source[4]),
            com_count = creds.coms.len(),
            "NETWORK_CREDENTIALS received"
        );
        self.add_peer_tags_and_capabilities(&creds.sections);
        for com in creds.coms {
            if com.issued_to != source {
                continue;
            }
            let Some(network_id) = com.qualifiers.iter().find(|q| q.id == 1).map(|q| q.value)
            else {
                continue;
            };
            if let Some(net) = self.find_network_mut(network_id) {
                net.peer_coms.retain(|(addr, _)| *addr != source);
                net.peer_coms.push((source, com));
            }
        }
    }

    fn handle_rendezvous(&mut self, data: &[u8], _from: SocketAddr, now_ms: u64) {
        let payload_data = if data.len() > 28 { &data[28..] } else { return };
        let rendezvous = match RendezvousPayload::deserialize(payload_data) {
            Ok(r) => r,
            Err(_) => return,
        };
        // Only roots introduce peers, only peers we know are contacted, and
        // only at endpoints fit for ZeroTier traffic (ZeroTierOne
        // `_doRENDEZVOUS`); anyone else could make us HELLO arbitrary hosts.
        let Some(source) = PacketHeader::from_bytes(data).map(|h| h.source_address()) else {
            return;
        };
        if !self.topology.roots.contains(&source)
            || self.topology.get_peer(&rendezvous.peer_address).is_none()
            || !rendezvous
                .address
                .to_socket_addr()
                .is_some_and(|addr| self.should_use_path_for_zerotier_traffic(&addr))
        {
            return;
        }

        tracing::info!(
            target: "manytier",
            event = "rendezvous_received",
            peer = %format_args!("{:02x}{:02x}{:02x}{:02x}{:02x}",
                rendezvous.peer_address[0], rendezvous.peer_address[1],
                rendezvous.peer_address[2], rendezvous.peer_address[3],
                rendezvous.peer_address[4]),
            "RENDEZVOUS received"
        );

        // Get the indicated peer's address as a socket addr
        if let Some(target_addr) = rendezvous.address.to_socket_addr() {
            // Build and send a HELLO to the indicated address
            if self.identity.secret.is_some() {
                let hello_secret = self
                    .shared_secret_for_peer(&rendezvous.peer_address)
                    .unwrap_or([0u8; 48]);
                // See ZeroTierOne 1.14.2 node/Peer.cpp:430-431
                let planet_id = self
                    .topology
                    .planet
                    .as_ref()
                    .map(|p| p.id)
                    .unwrap_or(zerotier_protocol::constants::WORLD_ID_EARTH);
                let planet_ts = self
                    .topology
                    .planet
                    .as_ref()
                    .map(|p| p.timestamp)
                    .unwrap_or(0);
                let packet_id = self.allocate_request_id();
                let mut buf = [0u8; 512];
                if let Ok((len, _)) = RootManager::build_hello(
                    &self.identity,
                    &rendezvous.peer_address,
                    target_addr,
                    now_ms,
                    packet_id,
                    &hello_secret,
                    &mut buf,
                    planet_id,
                    planet_ts,
                    &self.hello_worlds(),
                ) {
                    tracing::info!(
                        target: "manytier",
                        event = "hello_sent",
                        peer = %format_args!("{:02x}{:02x}{:02x}{:02x}{:02x}",
                            rendezvous.peer_address[0], rendezvous.peer_address[1],
                            rendezvous.peer_address[2], rendezvous.peer_address[3],
                            rendezvous.peer_address[4]),
                        endpoint = %target_addr,
                        "rendezvous: sending hole-punch HELLO"
                    );
                    self.actions.push(NodeAction::SendTo {
                        data: buf[..len].to_vec(),
                        address: target_addr,
                    });
                }
            }
        }
    }

    /// Handle relay: forward a packet not destined for us.
    ///
    /// When this node acts as a root and relays a packet between two peers that
    /// both have active sessions, it sends RENDEZVOUS to each peer with the
    /// other's physical address. This triggers UDP hole-punching so the peers
    /// can establish a direct path.
    /// Forward a packet addressed to someone else.
    ///
    /// ZeroTier One relays for anyone only when it is a root, and otherwise
    /// only for paths it trusts (node/Switch.cpp onRemotePacket). A ManyTier
    /// root need not list itself as one, so trust here means an
    /// authenticated packet arrived on `from` within ZT_TRUST_EXPIRATION:
    /// spoofed or never-authenticated sources cannot use us as a relay.
    fn handle_relay(&mut self, data: &mut [u8], from: SocketAddr, now_ms: u64) {
        let our_address = *self.identity.address.as_bytes();
        let trusted = self.topology.roots.contains(&our_address)
            || self
                .trusted_paths
                .get(&from)
                .is_some_and(|seen| now_ms.saturating_sub(*seen) < ZT_TRUST_EXPIRATION);
        if !trusted {
            tracing::debug!(
                target: "manytier",
                event = "relay_from_untrusted_path_dropped",
                from = %from,
                "not relaying for a path without an authenticated session"
            );
            return;
        }

        // Increment hop count
        if !Switch::increment_hops(data) {
            return; // Max hops reached, drop
        }

        // Route to destination
        let (source, dest) = {
            match PacketHeader::from_bytes(data) {
                Some(hdr) => (hdr.source_address(), hdr.dest),
                None => return,
            }
        };

        match Switch::route(&self.topology, &dest, now_ms) {
            RouteDecision::Direct { address } => {
                self.actions.push(NodeAction::SendTo {
                    data: data.to_vec(),
                    address,
                });

                // Introduce the two peers so they can punch a direct path,
                // at most once per ZT_MIN_UNITE_INTERVAL per pair.
                if self.should_unite(&source, &dest, now_ms) {
                    self.maybe_send_rendezvous(&source, &dest, now_ms);
                }
            }
            RouteDecision::Relay {
                root_address,
                root_zt_address,
                ..
            } => {
                // Never bounce a packet back to the root that sent it.
                if root_zt_address == source {
                    return;
                }
                self.actions.push(NodeAction::SendTo {
                    data: data.to_vec(),
                    address: root_address,
                });
            }
            RouteDecision::Drop => {
                // No route available
            }
        }
    }

    fn should_unite(&mut self, a: &[u8; 5], b: &[u8; 5], now_ms: u64) -> bool {
        let key = if a < b { (*a, *b) } else { (*b, *a) };
        let last = self.last_unite.entry(key).or_insert(0);
        if *last != 0 && now_ms.saturating_sub(*last) < ZT_MIN_UNITE_INTERVAL {
            return false;
        }
        *last = now_ms;
        true
    }

    /// Send RENDEZVOUS to two peers so they can establish a direct path.
    ///
    /// Both peers must have active sessions (shared secrets) and known physical
    /// addresses. The root tells each peer about the other's physical address.
    fn maybe_send_rendezvous(&mut self, source: &[u8; 5], dest: &[u8; 5], now_ms: u64) {
        // Get source peer info: shared secret + best physical address
        let source_info = self.topology.get_peer(source).and_then(|peer| {
            if let PeerState::Active { shared_secret, .. } = &peer.state {
                peer.best_path(now_ms).map(|p| (*shared_secret, p.address))
            } else {
                None
            }
        });

        // Get dest peer info: shared secret + best physical address
        let dest_info = self.topology.get_peer(dest).and_then(|peer| {
            if let PeerState::Active { shared_secret, .. } = &peer.state {
                peer.best_path(now_ms).map(|p| (*shared_secret, p.address))
            } else {
                None
            }
        });

        let (source_secret, source_phys) = match source_info {
            Some(info) => info,
            None => return,
        };
        let (dest_secret, dest_phys) = match dest_info {
            Some(info) => info,
            None => return,
        };

        tracing::info!(
            target: "manytier",
            event = "rendezvous_sent",
            peer_a = %format_args!("{:02x}{:02x}{:02x}{:02x}{:02x}",
                source[0], source[1], source[2], source[3], source[4]),
            peer_b = %format_args!("{:02x}{:02x}{:02x}{:02x}{:02x}",
                dest[0], dest[1], dest[2], dest[3], dest[4]),
            "root sending RENDEZVOUS"
        );

        // Tell source peer about dest's physical address
        let dest_inet = InetAddress::from_socket_addr(dest_phys);
        let packet_id = self.allocate_packet_id();
        let mut buf = [0u8; 128];
        if let Ok(len) = RootManager::build_rendezvous(
            &self.identity,
            source,
            dest,
            dest_inet,
            &source_secret,
            packet_id,
            &mut buf,
        ) {
            self.actions.push(NodeAction::SendTo {
                data: buf[..len].to_vec(),
                address: source_phys,
            });
        }

        // Tell dest peer about source's physical address
        let source_inet = InetAddress::from_socket_addr(source_phys);
        let packet_id = self.allocate_packet_id();
        let mut buf = [0u8; 128];
        if let Ok(len) = RootManager::build_rendezvous(
            &self.identity,
            dest,
            source,
            source_inet,
            &dest_secret,
            packet_id,
            &mut buf,
        ) {
            self.actions.push(NodeAction::SendTo {
                data: buf[..len].to_vec(),
                address: dest_phys,
            });
        }
    }

    /// Handle an incoming fragment.
    fn handle_fragment(&mut self, data: &[u8], from: SocketAddr, now_ms: u64) {
        let frag_hdr = match FragmentHeader::from_bytes(data) {
            Some(h) => h,
            None => return,
        };

        if frag_hdr.dest != *self.identity.address.as_bytes() {
            self.relay_fragment(data, frag_hdr.dest, now_ms);
            return;
        }

        let packet_id = frag_hdr.packet_id_u64();
        let fragment_number = frag_hdr.fragment_number();
        let total_fragments = frag_hdr.total_fragments();

        // Fragment payload starts after the 16-byte fragment header
        let fragment_data = if data.len() > 16 {
            data[16..].to_vec()
        } else {
            return;
        };

        if let Some(assembled) = self.reassembly.insert(
            packet_id,
            fragment_number,
            total_fragments,
            fragment_data,
            now_ms,
        ) {
            let mut assembled = assembled;
            self.process_whole_packet(&mut assembled, from, now_ms);
        }
    }

    /// Forward a fragment addressed to another node, like the head of its
    /// series (ZeroTierOne node/Switch.cpp relays fragments the same way).
    fn relay_fragment(&mut self, data: &[u8], dest: [u8; 5], now_ms: u64) {
        let mut fragment = data.to_vec();
        let hops = fragment[15];
        if hops >= zerotier_protocol::constants::ZT_RELAY_MAX_HOPS {
            return;
        }
        fragment[15] = hops + 1;
        match Switch::route(&self.topology, &dest, now_ms) {
            RouteDecision::Direct { address } => {
                self.actions.push(NodeAction::SendTo {
                    data: fragment,
                    address,
                });
            }
            RouteDecision::Relay { root_address, .. } => {
                self.actions.push(NodeAction::SendTo {
                    data: fragment,
                    address: root_address,
                });
            }
            RouteDecision::Drop => {}
        }
    }

    /// Queue due NETWORK_CONFIG_REQUESTs, rate limited per network.
    fn queue_config_requests(&mut self, now_ms: u64) {
        const CONFIG_REQUEST_INTERVAL_MS: u64 = 30_000;
        // ZT_NETWORK_AUTOCONF_DELAY: a configured network asks again this
        // often, so pool, route and member changes reach it within a minute.
        const NETWORK_AUTOCONF_DELAY_MS: u64 = 60_000;
        let our_address_bytes = *self.identity.address.as_bytes();
        let config_requests: Vec<(u64, [u8; 5], bool)> = self
            .networks
            .iter_mut()
            .filter_map(|net| {
                let is_refresh = net.our_com.is_some();
                let autoconf_due = is_refresh
                    && now_ms.saturating_sub(net.last_config_request) >= NETWORK_AUTOCONF_DELAY_MS;
                if !net.our_com_refresh_due(now_ms) && !net.pending_config_request && !autoconf_due
                {
                    return None;
                }
                net.pending_config_request = true;
                if net.last_config_request != 0
                    && now_ms.saturating_sub(net.last_config_request) < CONFIG_REQUEST_INTERVAL_MS
                {
                    return None;
                }

                let ctrl_addr = controller_address_from_network_id(net.network_id);
                Some((net.network_id, ctrl_addr, is_refresh))
            })
            .collect();

        for (network_id, ctrl_addr, is_refresh) in &config_requests {
            if *ctrl_addr == our_address_bytes {
                // We are this network's controller. ZeroTier One asks its
                // local controller directly (Network::requestConfiguration);
                // the host answers through apply_local_network_config.
                self.actions.push(NodeAction::NetworkConfigRequested {
                    requester_address: our_address_bytes,
                    network_id: *network_id,
                    dict_data: build_network_config_request_metadata(),
                    from: SocketAddr::from(([0, 0, 0, 0], 0)),
                    packet_id: 0,
                });
                if let Some(net) = self.find_network_mut(*network_id) {
                    net.last_config_request = now_ms;
                }
                continue;
            }
            let dest_addr = self
                .topology
                .get_peer(ctrl_addr)
                .and_then(|p| p.paths.first())
                .map(|path| path.address)
                .or_else(|| {
                    // Fall back to first root as relay
                    self.topology.roots.first().and_then(|root_addr| {
                        self.topology
                            .get_peer(root_addr)
                            .and_then(|p| p.paths.first())
                            .map(|path| path.address)
                    })
                });

            if let Some(phys_addr) = dest_addr {
                // Only send NCR after an active HELLO session with the controller.
                // Sending before OK(HELLO) means the controller hasn't verified our
                // identity yet and will silently drop the encrypted packet.
                let peer_active = self
                    .topology
                    .get_peer(ctrl_addr)
                    .is_some_and(|p| matches!(p.state, PeerState::Active { .. }));
                if !peer_active {
                    // A hosted/remote controller is not in our planet or moons, so
                    // nothing else ever resolves its identity. Request WHOIS via the
                    // roots here; the OK(WHOIS) handler then sends a relayed HELLO,
                    // and once the session is Active the NCR goes out on a later tick.
                    const CONTROLLER_WHOIS_RETRY_INTERVAL_MS: u64 = 10_000;
                    let whois_due = match self.topology.pending_whois.get(ctrl_addr) {
                        Some((sent_ms, _)) => {
                            now_ms.saturating_sub(*sent_ms) >= CONTROLLER_WHOIS_RETRY_INTERVAL_MS
                        }
                        None => true,
                    };
                    if whois_due {
                        self.topology.pending_whois.insert(*ctrl_addr, (now_ms, 0));
                        tracing::info!(
                            target: "manytier",
                            event = "controller_whois_requested",
                            network_id = %format_args!("{:016x}", network_id),
                            controller = %format_args!(
                                "{:02x}{:02x}{:02x}{:02x}{:02x}",
                                ctrl_addr[0],
                                ctrl_addr[1],
                                ctrl_addr[2],
                                ctrl_addr[3],
                                ctrl_addr[4]
                            ),
                            "requesting WHOIS for controller before NETWORK_CONFIG_REQUEST"
                        );
                        self.actions.push(NodeAction::WhoisNeeded {
                            addresses: vec![*ctrl_addr],
                        });
                    }
                    tracing::debug!(
                        target: "manytier",
                        event = "ncr_deferred_no_session",
                        controller = %format_args!(
                            "{:02x}{:02x}{:02x}{:02x}{:02x}",
                            ctrl_addr[0],
                            ctrl_addr[1],
                            ctrl_addr[2],
                            ctrl_addr[3],
                            ctrl_addr[4]
                        ),
                        "deferring NETWORK_CONFIG_REQUEST: no active session with controller"
                    );
                    continue;
                }
                let shared_secret = match self.shared_secret_for_peer(ctrl_addr) {
                    Some(s) => s,
                    None => continue,
                };
                let req = zerotier_protocol::verbs::network_config::NetworkConfigRequestPayload {
                    network_id: *network_id,
                    dict_data: build_network_config_request_metadata(),
                };

                let mut payload = [0u8; 512];
                let payload_len = req.serialize(&mut payload);
                let packet_id = self.allocate_request_id();
                if let Some(packet) = crate::vl2::build_encrypted_verb_packet(
                    packet_id,
                    &our_address_bytes,
                    ctrl_addr,
                    Verb::NetworkConfigRequest,
                    &payload[..payload_len],
                    &shared_secret,
                ) {
                    tracing::info!(
                        target: "manytier",
                        event = "config_request_sent",
                        network_id = %format_args!("{:016x}", network_id),
                        refresh = *is_refresh,
                        controller = %format_args!("{:02x}{:02x}{:02x}{:02x}{:02x}",
                            ctrl_addr[0], ctrl_addr[1], ctrl_addr[2], ctrl_addr[3], ctrl_addr[4]),
                        physical_address = %phys_addr,
                        "sent NETWORK_CONFIG_REQUEST"
                    );
                    self.actions.push(NodeAction::SendTo {
                        data: packet,
                        address: phys_addr,
                    });
                    if let Some(net) = self.find_network_mut(*network_id) {
                        net.last_config_request = now_ms;
                    }
                }
            } else {
                tracing::warn!(
                    target: "manytier",
                    event = "config_request_no_controller_path",
                    network_id = %format_args!("{:016x}", network_id),
                    controller = %format_args!(
                        "{:02x}{:02x}{:02x}{:02x}{:02x}",
                        ctrl_addr[0], ctrl_addr[1], ctrl_addr[2], ctrl_addr[3], ctrl_addr[4]
                    ),
                    "skipping NETWORK_CONFIG_REQUEST because no controller path or root relay is available"
                );
            }
        }
    }

    /// Send due NETWORK_CONFIG_REQUESTs now.
    pub fn flush_config_requests(&mut self, now_ms: u64) -> Vec<NodeAction> {
        let saved = core::mem::take(&mut self.actions);
        self.queue_config_requests(now_ms);
        core::mem::replace(&mut self.actions, saved)
    }

    /// Request a config refresh for an IP missing from the directory.
    pub fn note_unknown_destination(&mut self, network_id: u64, now_ms: u64) {
        // Traffic to an address the directory does not know (a scan, a
        // stale neighbor, a member that joined since the last config) must
        // not turn into a NETWORK_CONFIG_REQUEST per packet; one refresh
        // per 30 s per network is ample.
        const UNKNOWN_DESTINATION_REFRESH_MIN_INTERVAL_MS: u64 = 30_000;
        if let Some(net) = self.find_network_mut(network_id) {
            net.pending_config_request = true;
            if now_ms.saturating_sub(net.last_config_request)
                >= UNKNOWN_DESTINATION_REFRESH_MIN_INTERVAL_MS
            {
                net.last_config_request = 0;
            }
        }
    }

    /// Periodic maintenance: send keepalives, retry HELLOs, evict stale peers.
    ///
    /// Called every ZT_PING_CHECK_INTERVAL (5s). Performs:
    /// 1. Fragment reassembly eviction
    /// 2. Stale peer detection (500s activity timeout)
    /// 3. Peer ping (60s interval) via HELLO
    /// 4. Path heartbeat (14s interval)
    /// 5. Root reconnection for disconnected roots
    pub fn tick(&mut self, now_ms: u64) -> Vec<NodeAction> {
        const MULTICAST_LIKE_INTERVAL_MS: u64 = 30_000;
        const MULTICAST_GATHER_INTERVAL_MS: u64 = 45_000;
        const MULTICAST_SUBSCRIPTION_MAX_AGE_MS: u64 = 90_000;

        self.actions.clear();

        self.trusted_paths
            .retain(|_, seen| now_ms.saturating_sub(*seen) < ZT_TRUST_EXPIRATION);
        self.external_surfaces
            .retain(|_, (_, seen)| now_ms.saturating_sub(*seen) < ZT_SELFAWARENESS_ENTRY_TIMEOUT);
        self.last_unite
            .retain(|_, last| now_ms.saturating_sub(*last) < ZT_MIN_UNITE_INTERVAL);

        // 1. Evict stale fragments from reassembly buffer
        self.reassembly
            .evict_stale(now_ms, ZT_PATH_HEARTBEAT_PERIOD);
        self.multicast_manager
            .expire_old(now_ms, MULTICAST_SUBSCRIPTION_MAX_AGE_MS);
        self.pending_multicast_gathers.retain(|pending| {
            now_ms.saturating_sub(pending.requested_at_ms) <= MULTICAST_SUBSCRIPTION_MAX_AGE_MS
        });

        // Forget peers silent for ZT_PEER_ACTIVITY_TIMEOUT, as ZeroTierOne's
        // Topology::doPeriodicTasks does. Roots stay, and so do the
        // controllers of networks we are in: their keys verify every COM.
        let keep: BTreeSet<[u8; 5]> = self
            .topology
            .roots
            .iter()
            .copied()
            .chain(
                self.networks
                    .iter()
                    .map(|net| controller_address_from_network_id(net.network_id)),
            )
            .collect();
        self.topology.peers.retain(|addr, peer| {
            keep.contains(addr)
                || now_ms.saturating_sub(peer.last_heard(now_ms)) < ZT_PEER_ACTIVITY_TIMEOUT
        });

        // 2. Check for stale peers (no activity for 500s) and mark them
        let stale_addrs: Vec<[u8; 5]> = self
            .topology
            .peers
            .iter()
            .filter(|(_, peer)| peer.is_stale(now_ms))
            .map(|(addr, _)| *addr)
            .collect();

        for addr in &stale_addrs {
            if let Some(peer) = self.topology.get_peer_mut(addr) {
                peer.mark_stale(now_ms);
            }
        }

        let reconnect_targets: Vec<([u8; 5], SocketAddr)> = self
            .topology
            .peers
            .iter()
            .filter_map(|(addr, peer)| match peer.state {
                PeerState::Stale { .. } if peer.needs_reconnect(now_ms) => peer
                    .best_path(now_ms)
                    .or_else(|| peer.paths.first())
                    .map(|path| (*addr, path.address)),
                _ => None,
            })
            .collect();

        // 3. Check peers for needed pings (60s since last send)
        let mut ping_targets = Vec::new();
        for (addr, peer) in &self.topology.peers {
            if peer.needs_ping(now_ms) {
                if let Some(path) = peer.best_path(now_ms) {
                    ping_targets.push((*addr, path.address));
                } else if let Some(first_path) = peer.paths.first() {
                    ping_targets.push((*addr, first_path.address));
                }
            }
        }

        // 4. Check each path for heartbeat need (14s since last send)
        let mut heartbeat_targets = Vec::new();
        for (addr, peer) in &self.topology.peers {
            for path in &peer.paths {
                if path.needs_heartbeat(now_ms) && path.is_alive(now_ms) {
                    // Queue a keepalive (HELLO as keepalive)
                    if !ping_targets.iter().any(|(a, _)| a == addr) {
                        heartbeat_targets.push((*addr, path.address));
                    }
                }
            }
        }

        // Send HELLOs to peers that need pings
        for (addr, phys_addr) in &ping_targets {
            // Always use the DH-derived shared secret for HELLO armoring.
            // The official controller verifies the MAC using key_agree(sender_pubkey, ctrl_privkey).
            let hello_secret = self.shared_secret_for_peer(addr).unwrap_or([0u8; 48]);
            // See ZeroTierOne 1.14.2 node/Peer.cpp:430-431
            let planet_id = self
                .topology
                .planet
                .as_ref()
                .map(|p| p.id)
                .unwrap_or(zerotier_protocol::constants::WORLD_ID_EARTH);
            let planet_ts = self
                .topology
                .planet
                .as_ref()
                .map(|p| p.timestamp)
                .unwrap_or(0);

            let packet_id = self.allocate_request_id();
            let mut buf = [0u8; 512];
            if let Ok((len, _packet_id)) = RootManager::build_hello(
                &self.identity,
                addr,
                *phys_addr,
                now_ms,
                packet_id,
                &hello_secret,
                &mut buf,
                planet_id,
                planet_ts,
                &self.hello_worlds(),
            ) {
                tracing::info!(
                    target: "manytier",
                    event = "hello_sent",
                    peer = %format_args!("{:02x}{:02x}{:02x}{:02x}{:02x}",
                        addr[0], addr[1], addr[2], addr[3], addr[4]),
                    "sent HELLO"
                );
                self.actions.push(NodeAction::SendTo {
                    data: buf[..len].to_vec(),
                    address: *phys_addr,
                });
                if let Some(peer) = self.topology.get_peer_mut(addr) {
                    peer.on_hello_sent(0, now_ms);
                    if let Some(path) = peer
                        .paths
                        .iter_mut()
                        .find(|path| path.address == *phys_addr)
                    {
                        path.sent(now_ms);
                    }
                }
            }
        }

        // Send heartbeat HELLOs to paths that need keepalive
        for (addr, phys_addr) in &heartbeat_targets {
            // Use the DH-derived secret for HELLO armoring when we know the peer's identity.
            // Some older notes suggested a null-key first-contact HELLO for roots, but in
            // practice this causes `zerotier-one` to drop our HELLO in the localhost
            // controller harness, resulting in zero replies and no config assignment.
            let hello_secret = self.shared_secret_for_peer(addr).unwrap_or([0u8; 48]);
            // See ZeroTierOne 1.14.2 node/Peer.cpp:430-431
            let planet_id = self
                .topology
                .planet
                .as_ref()
                .map(|p| p.id)
                .unwrap_or(zerotier_protocol::constants::WORLD_ID_EARTH);
            let planet_ts = self
                .topology
                .planet
                .as_ref()
                .map(|p| p.timestamp)
                .unwrap_or(0);

            let packet_id = self.allocate_request_id();
            let mut buf = [0u8; 512];
            if let Ok((len, _packet_id)) = RootManager::build_hello(
                &self.identity,
                addr,
                *phys_addr,
                now_ms,
                packet_id,
                &hello_secret,
                &mut buf,
                planet_id,
                planet_ts,
                &self.hello_worlds(),
            ) {
                self.actions.push(NodeAction::SendTo {
                    data: buf[..len].to_vec(),
                    address: *phys_addr,
                });
                if let Some(peer) = self.topology.get_peer_mut(addr) {
                    peer.on_hello_sent(0, now_ms);
                    if let Some(path) = peer
                        .paths
                        .iter_mut()
                        .find(|path| path.address == *phys_addr)
                    {
                        path.sent(now_ms);
                    }
                }
            }
        }

        // 4b. Advertise our local endpoints to network peers.
        self.push_direct_paths(now_ms);

        // 5. Reconnect stale peers with exponential HELLO backoff.
        for (addr, phys_addr) in &reconnect_targets {
            let hello_secret = self.shared_secret_for_peer(addr).unwrap_or([0u8; 48]);
            // See ZeroTierOne 1.14.2 node/Peer.cpp:430-431
            let planet_id = self
                .topology
                .planet
                .as_ref()
                .map(|p| p.id)
                .unwrap_or(zerotier_protocol::constants::WORLD_ID_EARTH);
            let planet_ts = self
                .topology
                .planet
                .as_ref()
                .map(|p| p.timestamp)
                .unwrap_or(0);
            let packet_id = self.allocate_request_id();
            let mut buf = [0u8; 512];
            if let Ok((len, packet_id)) = RootManager::build_hello(
                &self.identity,
                addr,
                *phys_addr,
                now_ms,
                packet_id,
                &hello_secret,
                &mut buf,
                planet_id,
                planet_ts,
                &self.hello_worlds(),
            ) {
                self.actions.push(NodeAction::SendTo {
                    data: buf[..len].to_vec(),
                    address: *phys_addr,
                });
                if let Some(peer) = self.topology.get_peer_mut(addr) {
                    peer.on_hello_sent(packet_id, now_ms);
                    if let Some(path) = peer
                        .paths
                        .iter_mut()
                        .find(|path| path.address == *phys_addr)
                    {
                        path.sent(now_ms);
                    }
                }
            }
        }

        // 6. Ensure roots stay connected: re-HELLO to roots that are Unknown
        let root_reconnect: Vec<([u8; 5], SocketAddr)> = self
            .topology
            .roots
            .iter()
            .filter_map(|root_addr| {
                let peer = self.topology.peers.get(root_addr)?;
                if matches!(peer.state, PeerState::Unknown) {
                    peer.paths.first().map(|p| (*root_addr, p.address))
                } else {
                    None
                }
            })
            .collect();

        for (addr, phys_addr) in &root_reconnect {
            // Always use the DH-derived shared secret for HELLO armoring.
            let hello_secret = self.shared_secret_for_peer(addr).unwrap_or([0u8; 48]);
            // See ZeroTierOne 1.14.2 node/Peer.cpp:430-431
            let planet_id = self
                .topology
                .planet
                .as_ref()
                .map(|p| p.id)
                .unwrap_or(zerotier_protocol::constants::WORLD_ID_EARTH);
            let planet_ts = self
                .topology
                .planet
                .as_ref()
                .map(|p| p.timestamp)
                .unwrap_or(0);
            let packet_id = self.allocate_request_id();
            let mut buf = [0u8; 512];
            if let Ok((len, packet_id)) = RootManager::build_hello(
                &self.identity,
                addr,
                *phys_addr,
                now_ms,
                packet_id,
                &hello_secret,
                &mut buf,
                planet_id,
                planet_ts,
                &self.hello_worlds(),
            ) {
                tracing::info!(
                    target: "manytier",
                    event = "hello_sent",
                    peer = %format_args!("{:02x}{:02x}{:02x}{:02x}{:02x}",
                        addr[0], addr[1], addr[2], addr[3], addr[4]),
                    "sent HELLO to root (reconnect)"
                );
                self.actions.push(NodeAction::SendTo {
                    data: buf[..len].to_vec(),
                    address: *phys_addr,
                });
                if let Some(peer) = self.topology.get_peer_mut(addr) {
                    peer.on_hello_sent(packet_id, now_ms);
                    if let Some(path) = peer
                        .paths
                        .iter_mut()
                        .find(|path| path.address == *phys_addr)
                    {
                        path.sent(now_ms);
                    }
                }
            }
        }

        // 7. Send queued or proactive NETWORK_CONFIG_REQUEST packets.
        self.queue_config_requests(now_ms);
        let our_address_bytes = *self.identity.address.as_bytes();

        // 7. Periodically advertise and gather multicast membership.
        let mut due_likes: Vec<(usize, u64, Vec<[u8; 5]>)> = Vec::new();
        #[allow(clippy::type_complexity)]
        let mut due_gathers: Vec<(usize, u64, Vec<[u8; 5]>, Vec<MulticastGroupKey>)> = Vec::new();
        for (index, net) in self.networks.iter().enumerate() {
            let local_groups = net.multicast_groups.clone();
            if local_groups.is_empty() {
                continue;
            }

            let peers: Vec<[u8; 5]> = net
                .members
                .iter()
                .filter(|member| member.zt_address != our_address_bytes)
                .map(|member| member.zt_address)
                .collect();
            if peers.is_empty() {
                continue;
            }

            if now_ms.saturating_sub(net.last_multicast_like) >= MULTICAST_LIKE_INTERVAL_MS {
                due_likes.push((index, net.network_id, peers.clone()));
            }
            if now_ms.saturating_sub(net.last_multicast_gather) >= MULTICAST_GATHER_INTERVAL_MS {
                due_gathers.push((index, net.network_id, peers, local_groups));
            }
        }

        let mut unresolved_multicast = BTreeSet::new();
        for (index, network_id, peer_addresses) in due_likes {
            self.networks[index].last_multicast_like = now_ms;
            let like = zerotier_protocol::verbs::multicast::MulticastLikePayload {
                groups: self.networks[index]
                    .multicast_groups
                    .iter()
                    .map(
                        |group| zerotier_protocol::verbs::multicast::MulticastGroup {
                            network_id,
                            mac: group.mac,
                            adi: group.adi,
                        },
                    )
                    .collect(),
            };
            let mut payload = vec![0u8; like.groups.len() * 18];
            let payload_len = like.serialize(&mut payload);
            payload.truncate(payload_len);

            for peer_address in peer_addresses {
                let Some((path_address, shared_secret)) = self
                    .topology
                    .get_peer(&peer_address)
                    .and_then(|peer| peer.best_path(now_ms).zip(peer.shared_secret()))
                    .map(|(path, secret)| (path.address, *secret))
                else {
                    unresolved_multicast.insert(peer_address);
                    continue;
                };

                let packet_id = self.allocate_packet_id();
                if let Some(packet) = crate::vl2::build_encrypted_verb_packet(
                    packet_id,
                    &our_address_bytes,
                    &peer_address,
                    Verb::MulticastLike,
                    &payload,
                    &shared_secret,
                ) {
                    self.actions.push(NodeAction::SendTo {
                        data: packet,
                        address: path_address,
                    });
                }
            }
        }

        for (index, network_id, peer_addresses, groups) in due_gathers {
            self.networks[index].last_multicast_gather = now_ms;
            for peer_address in peer_addresses {
                let Some((path_address, shared_secret)) = self
                    .topology
                    .get_peer(&peer_address)
                    .and_then(|peer| peer.best_path(now_ms).zip(peer.shared_secret()))
                    .map(|(path, secret)| (path.address, *secret))
                else {
                    unresolved_multicast.insert(peer_address);
                    continue;
                };

                for group in &groups {
                    let gather = zerotier_protocol::verbs::multicast::MulticastGatherPayload {
                        network_id,
                        flags: 0,
                        mac: group.mac,
                        adi: group.adi,
                        gather_limit: 64,
                        com: None,
                    };
                    let mut payload = [0u8; 256];
                    let payload_len = gather.serialize(&mut payload);
                    let packet_id = self.allocate_request_id();
                    if let Some(packet) = crate::vl2::build_encrypted_verb_packet(
                        packet_id,
                        &our_address_bytes,
                        &peer_address,
                        Verb::MulticastGather,
                        &payload[..payload_len],
                        &shared_secret,
                    ) {
                        self.pending_multicast_gathers.push(PendingMulticastGather {
                            packet_id,
                            requested_at_ms: now_ms,
                            network_id,
                            mac: group.mac,
                            adi: group.adi,
                        });
                        self.actions.push(NodeAction::SendTo {
                            data: packet,
                            address: path_address,
                        });
                    }
                }
            }
        }

        if !unresolved_multicast.is_empty() {
            self.actions.push(NodeAction::WhoisNeeded {
                addresses: unresolved_multicast.into_iter().collect(),
            });
        }

        core::mem::take(&mut self.actions)
    }

    /// Generate initial HELLO packets to all known roots.
    pub fn bootstrap(&mut self, now_ms: u64) -> Vec<NodeAction> {
        self.actions.clear();

        // Collect root info before mutation
        let root_info: Vec<([u8; 5], SocketAddr)> = self
            .topology
            .roots
            .iter()
            .filter_map(|addr| {
                let peer = self.topology.peers.get(addr)?;
                let path = peer.paths.first()?;
                Some((*addr, path.address))
            })
            .collect();

        // Build HELLO for each root
        for (root_addr, phys_addr) in root_info {
            let hello_secret = self.shared_secret_for_peer(&root_addr).unwrap_or([0u8; 48]);
            // See ZeroTierOne 1.14.2 node/Peer.cpp:430-431
            let planet_id = self
                .topology
                .planet
                .as_ref()
                .map(|p| p.id)
                .unwrap_or(zerotier_protocol::constants::WORLD_ID_EARTH);
            let planet_ts = self
                .topology
                .planet
                .as_ref()
                .map(|p| p.timestamp)
                .unwrap_or(0);
            let packet_id = self.allocate_request_id();
            let mut buf = [0u8; 512];
            if let Ok((len, packet_id)) = RootManager::build_hello(
                &self.identity,
                &root_addr,
                phys_addr,
                now_ms,
                packet_id,
                &hello_secret,
                &mut buf,
                planet_id,
                planet_ts,
                &self.hello_worlds(),
            ) {
                self.actions.push(NodeAction::SendTo {
                    data: buf[..len].to_vec(),
                    address: phys_addr,
                });

                // Mark peer as HelloSent
                if let Some(peer) = self.topology.get_peer_mut(&root_addr) {
                    peer.state = PeerState::HelloSent {
                        sent_at: now_ms,
                        packet_id,
                        retry_backoff_ms: ZT_PATH_HELLO_RATE_LIMIT,
                    };
                }
            }
        }

        self.root_manager.last_hello_sent = now_ms;
        core::mem::take(&mut self.actions)
    }

    /// Take pending actions.
    pub fn drain_actions(&mut self) -> Vec<NodeAction> {
        core::mem::take(&mut self.actions)
    }
}

#[cfg(feature = "native")]
fn decompress_packet(packet: &[u8]) -> Option<Vec<u8>> {
    if packet.len() < ZT_PACKET_IDX_PAYLOAD {
        return None;
    }

    let mut payload = vec![0u8; ZT_PACKET_DECOMPRESS_CAPACITY - ZT_PACKET_IDX_PAYLOAD];
    let decompressed_len =
        lz4_flex::block::decompress_into(&packet[ZT_PACKET_IDX_PAYLOAD..], &mut payload).ok()?;

    let mut decompressed = packet[..ZT_PACKET_IDX_PAYLOAD].to_vec();
    decompressed[ZT_PACKET_IDX_VERB] &= !VERB_FLAG_COMPRESSED;
    decompressed.extend_from_slice(&payload[..decompressed_len]);
    Some(decompressed)
}

#[cfg(not(feature = "native"))]
fn decompress_packet(_packet: &[u8]) -> Option<Vec<u8>> {
    None
}

fn build_aes_aad(packet: &[u8]) -> [u8; 11] {
    let mut aad = [0u8; 11];
    aad.copy_from_slice(&packet[8..19]);
    aad[10] &= 0xf8;
    aad
}

fn apply_legacy_ip_assignments(net: &mut NetworkMembership, dict: &Dictionary) -> bool {
    let mut parsed_assignment = false;

    if let Some(v4s) = dict.get_text("v4s") {
        for assignment in v4s.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if let Some((ip, prefix)) = parse_ipv4_cidr_text(assignment) {
                net.assigned_ipv4 = Some(ip);
                parsed_assignment = true;
                tracing::info!(
                    target: "manytier",
                    event = "ip_assignment_received",
                    source = "v4s",
                    ip = %ip,
                    prefix,
                    "applied IPv4 assignment"
                );
            }
        }
    }

    if let Some(v6s) = dict.get_text("v6s") {
        for assignment in v6s.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if let Some((ip, prefix)) = parse_ipv6_cidr_text(assignment) {
                net.assigned_ipv6 = Some(ip);
                parsed_assignment = true;
                tracing::info!(
                    target: "manytier",
                    event = "ip_assignment_received",
                    source = "v6s",
                    ip = %ip,
                    prefix,
                    "applied IPv6 assignment"
                );
            }
        }
    }

    parsed_assignment
}

fn parse_ipv4_cidr_text(value: &str) -> Option<(Ipv4Addr, u8)> {
    let (ip, prefix) = value.split_once('/')?;
    Some((ip.parse().ok()?, prefix.parse().ok()?))
}

fn parse_ipv6_cidr_text(value: &str) -> Option<(Ipv6Addr, u8)> {
    let (ip, prefix) = value.split_once('/')?;
    Some((ip.parse().ok()?, prefix.parse().ok()?))
}

fn summarize_dict_text_entries(dict: &Dictionary) -> String {
    let mut entries = Vec::new();
    for entry in dict.entries() {
        if !is_binary_dict_key(entry.key()) {
            if let Some(value) = entry.value_as_text() {
                entries.push(alloc::format!(
                    "{}={}",
                    entry.key(),
                    summarize_dict_text_value(value)
                ));
            } else {
                entries.push(alloc::format!(
                    "{}:<non-utf8:{}>",
                    entry.key(),
                    entry.value().len()
                ));
            }
        }
    }
    summarize_dict_entries(entries)
}

fn summarize_dict_binary_entries(dict: &Dictionary) -> String {
    let mut entries = Vec::new();
    for entry in dict.entries() {
        if is_binary_dict_key(entry.key()) {
            entries.push(alloc::format!("{}:{}", entry.key(), entry.value().len()));
        }
    }
    summarize_dict_entries(entries)
}

fn is_binary_dict_key(key: &str) -> bool {
    matches!(
        key,
        "C" | "CAP" | "COO" | "DNS" | "I" | "PM" | "R" | "RT" | "S" | "TAG"
    )
}

fn summarize_dict_entries(entries: Vec<String>) -> String {
    if entries.is_empty() {
        return String::from("-");
    }
    entries.join(",")
}

fn summarize_dict_text_value(value: &str) -> String {
    if value.len() <= 64 {
        return String::from(value);
    }

    let mut summary: String = value.chars().take(64).collect();
    summary.push_str("...");
    summary
}

fn summarize_dict_bytes_hex(data: &[u8], max_len: usize) -> String {
    if data.is_empty() {
        return String::from("-");
    }

    let take_len = data.len().min(max_len);
    let mut summary = String::new();
    for (index, byte) in data[..take_len].iter().enumerate() {
        if index > 0 {
            summary.push(' ');
        }
        summary.push_str(&alloc::format!("{:02x}", byte));
    }
    if take_len < data.len() {
        summary.push_str(" ...");
    }
    summary
}

fn summarize_dict_bytes_hex_tail(data: &[u8], max_len: usize) -> String {
    if data.is_empty() {
        return String::from("-");
    }

    if data.len() <= max_len {
        return summarize_dict_bytes_hex(data, max_len);
    }

    let start = data.len() - max_len;
    let mut summary = String::from("... ");
    summary.push_str(&summarize_dict_bytes_hex(&data[start..], max_len));
    summary
}

fn summarize_dict_ascii_preview(data: &[u8], max_len: usize) -> String {
    if data.is_empty() {
        return String::from("-");
    }

    let take_len = data.len().min(max_len);
    let mut summary = String::new();
    for &byte in &data[..take_len] {
        match byte {
            b'\r' => summary.push_str("\\r"),
            b'\n' => summary.push_str("\\n"),
            b'\t' => summary.push_str("\\t"),
            0x20..=0x7e => summary.push(byte as char),
            _ => summary.push('.'),
        }
    }
    if take_len < data.len() {
        summary.push_str("...");
    }
    summary
}

fn network_mtu_from_dict_data(dict_data: &[u8]) -> Option<u16> {
    let dict = Dictionary::deserialize(dict_data).ok()?;
    dict.get_hex_u64("mtu")?.try_into().ok()
}

const MANYTIER_NETWORK_CONFIG_VERSION: u64 = 7;
const MANYTIER_VENDOR_ZEROTIER: u64 = 1;
const MANYTIER_RULES_ENGINE_REVISION: u64 = 1;
const MANYTIER_MAX_NETWORK_RULES: u64 = 1024;
const MANYTIER_MAX_NETWORK_CAPABILITIES: u64 = 128;
const MANYTIER_MAX_CAPABILITY_RULES: u64 = 64;
const MANYTIER_MAX_NETWORK_TAGS: u64 = 128;

fn build_network_config_request_metadata() -> Vec<u8> {
    let mut dict = Dictionary::new();
    dict.add_int("v", MANYTIER_NETWORK_CONFIG_VERSION);
    dict.add_int("vend", MANYTIER_VENDOR_ZEROTIER);
    // Keep the capability dictionary aligned with the HELLO/OK(HELLO) wire
    // version so the controller does not promote us into AES_GMAC_SIV.
    dict.add_int("pv", MANYTIER_ADVERTISED_PROTOCOL_VERSION as u64);
    dict.add_int("majv", 1);
    dict.add_int("minv", 14);
    dict.add_int("revv", 2);
    dict.add_int("mr", MANYTIER_MAX_NETWORK_RULES);
    dict.add_int("mc", MANYTIER_MAX_NETWORK_CAPABILITIES);
    dict.add_int("mcr", MANYTIER_MAX_CAPABILITY_RULES);
    dict.add_int("mt", MANYTIER_MAX_NETWORK_TAGS);
    dict.add_int("f", 0);
    dict.add_int("revr", MANYTIER_RULES_ENGINE_REVISION);
    dict.add_text("o", manytier_network_config_request_os_arch());
    dict.serialize()
}

fn manytier_network_config_request_os_arch() -> &'static str {
    if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        "linux/x86_64"
    } else if cfg!(all(target_os = "linux", target_arch = "x86")) {
        "linux/x86"
    } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        "linux/arm64"
    } else if cfg!(all(target_os = "linux", target_arch = "arm")) {
        "linux/arm"
    } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        "macos/x86_64"
    } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        "macos/arm64"
    } else if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        "windows/x86_64"
    } else if cfg!(all(target_os = "windows", target_arch = "x86")) {
        "windows/x86"
    } else {
        "unknown/unknown"
    }
}

#[allow(clippy::type_complexity)]
fn peer_directory_from_dict_data(
    dict_data: &[u8],
    network_id: u64,
    our_address: [u8; 5],
) -> Option<(Vec<NetworkMember>, Vec<([u8; 5], CertificateOfMembership)>)> {
    let dict = Dictionary::deserialize(dict_data).ok()?;
    let data = dict.get_binary("PM")?;
    if data.len() < 2 {
        return None;
    }

    let count = u16::from_be_bytes([data[0], data[1]]) as usize;
    let mut pos = 2;
    let mut members = Vec::with_capacity(count);
    let mut peer_coms = Vec::new();

    for _ in 0..count {
        if pos + 5 > data.len() {
            return None;
        }
        let mut node_id = [0u8; 5];
        node_id.copy_from_slice(&data[pos..pos + 5]);
        pos += 5;

        let (ipv4, consumed_v4) = inet_v4_from_bytes(&data[pos..])?;
        pos += consumed_v4;
        let (ipv6, consumed_v6) = inet_v6_from_bytes(&data[pos..])?;
        pos += consumed_v6;

        let (com, consumed_com) = CertificateOfMembership::deserialize(&data[pos..]).ok()?;
        pos += consumed_com;

        members.push(NetworkMember {
            zt_address: node_id,
            mac: crate::ethernet::derive_mac(&node_id, network_id),
            ipv4,
            ipv6,
            authorized: true,
        });

        if node_id != our_address {
            peer_coms.push((node_id, com));
        }
    }

    Some((members, peer_coms))
}

fn inet_v4_from_bytes(data: &[u8]) -> Option<(Option<(Ipv4Addr, u8)>, usize)> {
    let (inet, consumed) = InetAddress::deserialize(data).ok()?;
    match inet {
        InetAddress::Null => Some((None, consumed)),
        InetAddress::V4 { ip, port } => Some((Some((Ipv4Addr::from(ip), port as u8)), consumed)),
        InetAddress::V6 { .. } => None,
    }
}

fn inet_v6_from_bytes(data: &[u8]) -> Option<(Option<(Ipv6Addr, u8)>, usize)> {
    let (inet, consumed) = InetAddress::deserialize(data).ok()?;
    match inet {
        InetAddress::Null => Some((None, consumed)),
        InetAddress::V6 { ip, port } => Some((Some((Ipv6Addr::from(ip), port as u8)), consumed)),
        InetAddress::V4 { .. } => None,
    }
}

/// Our capabilities then tags as the trailing sections of as few
/// NETWORK_CREDENTIALS packets as hold them (always at least one).
fn credential_sections(
    capabilities: &[crate::controller::rules::CapabilityCredential],
    tags: &[crate::controller::rules::TagCredential],
) -> Vec<Vec<u8>> {
    // What one packet holds besides its header and our COM.
    const ROOM: usize = ZT_MAX_PACKET_FRAGMENTS * ZT_DEFAULT_PHYSMTU - 1024;
    fn take(
        items: &mut core::iter::Peekable<vec::IntoIter<Vec<u8>>>,
        used: &mut usize,
    ) -> (u16, Vec<u8>) {
        let (mut count, mut bytes) = (0, Vec::new());
        while let Some(item) = items.next_if(|item| *used == 0 || *used + item.len() <= ROOM) {
            *used += item.len();
            bytes.extend_from_slice(&item);
            count += 1;
        }
        (count, bytes)
    }
    let encoded = |write: &dyn Fn(&mut Vec<u8>)| {
        let mut buf = Vec::new();
        write(&mut buf);
        buf
    };
    let mut caps = capabilities
        .iter()
        .map(|cap| encoded(&|buf| cap.serialize(buf)))
        .collect::<Vec<_>>()
        .into_iter()
        .peekable();
    let mut tags = tags
        .iter()
        .map(|tag| encoded(&|buf| tag.serialize(buf)))
        .collect::<Vec<_>>()
        .into_iter()
        .peekable();
    let mut sections = Vec::new();
    loop {
        let mut used = 0;
        let (cap_count, cap_bytes) = take(&mut caps, &mut used);
        let (tag_count, tag_bytes) = take(&mut tags, &mut used);
        sections.push(NetworkCredentialsPayload::sections_from(
            cap_count, &cap_bytes, tag_count, &tag_bytes,
        ));
        if caps.peek().is_none() && tags.peek().is_none() {
            return sections;
        }
    }
}

pub(crate) fn controller_address_from_network_id(network_id: u64) -> [u8; 5] {
    let controller = network_id >> 24;
    [
        ((controller >> 32) & 0xFF) as u8,
        ((controller >> 24) & 0xFF) as u8,
        ((controller >> 16) & 0xFF) as u8,
        ((controller >> 8) & 0xFF) as u8,
        (controller & 0xFF) as u8,
    ]
}

#[cfg(test)]
fn network_id_for_controller(address: [u8; 5]) -> u64 {
    ((((address[0] as u64) << 32)
        | ((address[1] as u64) << 24)
        | ((address[2] as u64) << 16)
        | ((address[3] as u64) << 8)
        | (address[4] as u64))
        << 24)
        | 0x000001
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::controller::dictionary::Dictionary;
    use crate::ethernet;
    use crate::network::{NetworkMember, NetworkMembership};
    use core::net::Ipv4Addr;
    use zerotier_crypto::identity::{Address, PublicKey};
    use zerotier_crypto::salsa;
    use zerotier_protocol::constants::{
        CIPHER_SUITE_AES_GMAC_SIV, CIPHER_SUITE_C25519_POLY1305_SALSA2012, VERB_FLAG_COMPRESSED,
    };
    use zerotier_protocol::inet_address::InetAddress;
    use zerotier_protocol::verbs::network_config::{
        CertificateOfMembership, ComQualifier, NetworkConfigPayload, NetworkConfigRequestPayload,
    };
    use zerotier_protocol::world::WorldRoot;

    fn test_identity(addr_byte: u8) -> Identity {
        let address = Address::new([0xa0, 0xb1, 0xc2, 0xd3, addr_byte]).unwrap();
        let mut pk_bytes = [0u8; 64];
        for (i, b) in pk_bytes.iter_mut().enumerate() {
            *b = (i as u8).wrapping_add(addr_byte);
        }
        let public_key = PublicKey::from_bytes(&pk_bytes).unwrap();
        Identity {
            address,
            public_key,
            secret: None,
        }
    }

    fn make_synthetic_planet() -> Vec<u8> {
        let root_id = test_identity(0xe0);
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[0x42; 32]);
        let mut public_key_bytes = [0u8; 64];
        public_key_bytes[32..].copy_from_slice(signing_key.verifying_key().as_bytes());
        crate::controller::world_gen::generate_planet(
            149604618,
            1000000,
            alloc::vec![WorldRoot {
                identity: root_id,
                endpoints: alloc::vec![InetAddress::V4 {
                    ip: [192, 168, 1, 1],
                    port: 9993,
                }],
            }],
            &signing_key,
            &public_key_bytes,
        )
    }

    fn add_active_peer(
        node: &mut Node,
        peer_id: Identity,
        socket: SocketAddr,
        shared_secret: [u8; 48],
    ) -> [u8; 5] {
        let peer_address = *peer_id.address.as_bytes();
        node.topology.add_peer(peer_id);
        let peer = node.topology.get_peer_mut(&peer_address).unwrap();
        peer.add_path(socket, true, 1000);
        peer.state = PeerState::new_active(shared_secret, 10, 1000, 1000);
        peer_address
    }

    /// Give `node` controller-signed COMs for itself and for `peers` on
    /// `network_id`, and the controller's identity so they verify.
    fn certify(node: &mut Node, network_id: u64, peers: &[[u8; 5]]) {
        use crate::controller::engine::{build_signed_com, zt_address_to_u64};

        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[0x55; 32]);
        let controller = controller_address_from_network_id(network_id);
        let mut public_key = [0u8; 64];
        public_key[32..].copy_from_slice(signing_key.verifying_key().as_bytes());
        node.topology.add_peer(Identity {
            address: Address::new(controller).unwrap(),
            public_key: PublicKey::from_bytes(&public_key).unwrap(),
            secret: None,
        });
        let com_for = |address: &[u8; 5]| {
            build_signed_com(
                &signing_key,
                &controller,
                network_id,
                zt_address_to_u64(address),
                1000,
            )
        };
        let our_address = *node.identity.address.as_bytes();
        let net = node.find_network_mut(network_id).unwrap();
        net.our_com = Some(com_for(&our_address));
        for peer in peers {
            net.peer_coms.push((*peer, com_for(peer)));
        }
    }

    fn make_membership_with_peer(
        network_id: u64,
        our_address: [u8; 5],
        peer_address: [u8; 5],
    ) -> NetworkMembership {
        let mut membership = NetworkMembership::new(network_id, 2800);
        membership.members.push(NetworkMember {
            zt_address: peer_address,
            mac: ethernet::derive_mac(&peer_address, network_id),
            ipv4: Some((Ipv4Addr::new(10, 147, 20, 2), 24)),
            ipv6: None,
            authorized: true,
        });
        membership.members.push(NetworkMember {
            zt_address: our_address,
            mac: ethernet::derive_mac(&our_address, network_id),
            ipv4: Some((Ipv4Addr::new(10, 147, 20, 1), 24)),
            ipv6: None,
            authorized: true,
        });
        membership
    }

    fn make_com(network_id: u64, timestamp: u64, issued_to: [u8; 5]) -> CertificateOfMembership {
        let issued_to_u64 = ((issued_to[0] as u64) << 32)
            | ((issued_to[1] as u64) << 24)
            | ((issued_to[2] as u64) << 16)
            | ((issued_to[3] as u64) << 8)
            | (issued_to[4] as u64);
        CertificateOfMembership {
            issued_to,
            qualifiers: vec![
                ComQualifier {
                    id: 0,
                    value: timestamp,
                    max_delta: 360_000,
                },
                ComQualifier {
                    id: 1,
                    value: network_id,
                    max_delta: 0,
                },
                ComQualifier {
                    id: 2,
                    value: issued_to_u64,
                    max_delta: 0,
                },
            ],
            signer_address: [0; 5],
            signature: [0; 96],
        }
    }

    fn dearmor_for_test(data: &[u8], shared_secret: &[u8; 48]) -> Vec<u8> {
        let mut packet = data.to_vec();
        salsa::dearmor_packet(shared_secret, &mut packet).unwrap();
        packet
    }

    fn build_compressed_encrypted_verb_packet(
        packet_id: u64,
        our_address: &[u8; 5],
        dest_address: &[u8; 5],
        verb: Verb,
        payload: &[u8],
        shared_secret: &[u8; 48],
    ) -> Vec<u8> {
        let compressed_payload = lz4_flex::block::compress(payload);
        let mut packet = vec![0u8; ZT_PACKET_IDX_PAYLOAD + compressed_payload.len()];
        packet[0..8].copy_from_slice(&packet_id.to_be_bytes());
        packet[8..13].copy_from_slice(dest_address);
        packet[13..18].copy_from_slice(our_address);
        packet[18] = CIPHER_SUITE_C25519_POLY1305_SALSA2012 << 3;
        packet[19..27].copy_from_slice(&[0u8; 8]);
        packet[27] = verb.to_byte() | VERB_FLAG_COMPRESSED;
        packet[ZT_PACKET_IDX_PAYLOAD..].copy_from_slice(&compressed_payload);
        salsa::armor_packet(shared_secret, &mut packet, true).unwrap();
        packet
    }

    #[test]
    fn node_new_with_synthetic_planet() {
        let id = test_identity(0x01);
        let planet = make_synthetic_planet();
        let node = Node::new(id, &planet, 1).unwrap();
        assert!(!node.topology.roots.is_empty());
        assert!(node.topology.planet.is_some());
    }

    #[test]
    fn online_only_while_a_root_was_heard_from_recently() {
        let planet = make_synthetic_planet();
        let mut node = Node::new(test_identity(0x01), &planet, 1).unwrap();
        assert!(!node.online(1000), "no root has answered yet");

        // A leaf answering is not a path to the network.
        add_active_peer(
            &mut node,
            test_identity(0x02),
            "127.0.0.1:9994".parse().unwrap(),
            [7; 48],
        );
        assert!(!node.online(1000));

        let root = *test_identity(0xe0).address.as_bytes();
        node.topology.get_peer_mut(&root).unwrap().state =
            PeerState::new_active([9; 48], 10, 1000, 1000);
        assert!(node.online(1000));
        assert!(node.online(1000 + ZT_PEER_ACTIVITY_TIMEOUT - 1));
        assert!(!node.online(1000 + ZT_PEER_ACTIVITY_TIMEOUT));
    }

    #[test]
    fn a_controller_verifies_credentials_with_its_own_key() {
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[0x55; 32]);
        let mut public_key = [0u8; 64];
        public_key[32..].copy_from_slice(signing_key.verifying_key().as_bytes());
        let identity = Identity {
            address: Address::new([0xa0, 0xb1, 0xc2, 0xd3, 0x01]).unwrap(),
            public_key: PublicKey::from_bytes(&public_key).unwrap(),
            secret: None,
        };
        let our_address = *identity.address.as_bytes();
        let node = Node::new(identity, &make_synthetic_planet(), 1).unwrap();
        let network_id = network_id_for_controller(our_address);

        assert!(node.topology.get_peer(&our_address).is_none());
        assert_eq!(
            node.controller_verifying_key(network_id),
            Some(signing_key.verifying_key())
        );
    }

    #[test]
    fn a_controller_asks_itself_for_its_own_networks_config() {
        let mut node = Node::new(test_identity(0x01), &make_synthetic_planet(), 1).unwrap();
        let our_address = *node.identity.address.as_bytes();
        let network_id = network_id_for_controller(our_address);
        node.join_network(NetworkMembership::new(network_id, 2800));

        let actions = node.tick(1000);
        assert!(actions.iter().any(|action| matches!(
            action,
            NodeAction::NetworkConfigRequested { requester_address, network_id: id, .. }
                if *requester_address == our_address && *id == network_id
        )));
        assert!(!actions.iter().any(|action| matches!(
            action,
            NodeAction::WhoisNeeded { addresses } if addresses.contains(&our_address)
        )));

        let mut dict = Dictionary::new();
        dict.add_text("n", "home");
        node.apply_local_network_config(network_id, dict.serialize());
        assert_eq!(node.find_network(network_id).unwrap().name, "home");

        node.local_network_config_failed(network_id, ConfigFailure::AccessDenied);
        assert_eq!(
            node.find_network(network_id).unwrap().status_name(),
            "ACCESS_DENIED"
        );
    }

    #[test]
    fn a_root_is_online_by_itself() {
        let planet = make_synthetic_planet();
        let node = Node::new(test_identity(0xe0), &planet, 1).unwrap();
        assert!(node.online(1000));
    }

    #[test]
    fn node_new_with_bad_planet_fails() {
        let id = test_identity(0x01);
        let bad_data = [0u8; 10];
        assert!(Node::new(id, &bad_data, 1).is_err());
    }

    #[test]
    fn bootstrap_generates_send_actions() {
        let id = test_identity(0x01);
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();
        let actions = node.bootstrap(1000);

        // Should generate one SendTo for the single root
        assert_eq!(actions.len(), 1);
        match &actions[0] {
            NodeAction::SendTo { data, address } => {
                assert!(!data.is_empty());
                assert_eq!(address.port(), 9993);
            }
            _ => panic!("expected SendTo"),
        }
    }

    #[test]
    fn bootstrap_marks_peers_as_hello_sent() {
        let id = test_identity(0x01);
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();
        node.bootstrap(1000);

        let root_addr = node.topology.roots[0];
        let peer = node.topology.get_peer(&root_addr).unwrap();
        assert!(matches!(
            peer.state,
            PeerState::HelloSent { sent_at: 1000, .. }
        ));
    }

    #[test]
    fn receive_packet_too_short_returns_empty() {
        let id = test_identity(0x01);
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();
        let mut data = [0u8; 10];
        let from: SocketAddr = "10.0.0.1:9993".parse().unwrap();
        let actions = node.receive_packet(&mut data, from, 1000);
        assert!(actions.is_empty());
    }

    #[test]
    fn receive_packet_not_for_us_relays_only_for_trusted_paths() {
        let id = test_identity(0x01);
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();

        // Build a packet destined for someone else
        let mut pkt = [0u8; 64];
        pkt[0..8].copy_from_slice(&1000u64.to_be_bytes()); // IV
        pkt[8..13].copy_from_slice(&[0xfe, 0xfe, 0xfd, 0xfc, 0xfb]); // dest = not us
        pkt[13..18].copy_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55]); // source
        pkt[18] = 0; // flags: cipher suite 0, hops 0
        pkt[27] = 0x01; // verb = HELLO

        // Nothing authenticated has arrived from this address: no relay.
        let from: SocketAddr = "10.0.0.1:9993".parse().unwrap();
        let actions = node.receive_packet(&mut pkt.clone(), from, 1000);
        assert!(actions.is_empty(), "untrusted source must not be relayed");

        // Once a session is authenticated on the path, the root relays.
        node.trusted_paths.insert(from, 900);
        let actions = node.receive_packet(&mut pkt.clone(), from, 1000);
        let has_send = actions
            .iter()
            .any(|a| matches!(a, NodeAction::SendTo { .. }));
        assert!(has_send, "relay should produce SendTo to root");

        // Trust expires.
        let later = 900 + ZT_TRUST_EXPIRATION;
        assert!(node
            .receive_packet(&mut pkt.clone(), from, later)
            .is_empty());
    }

    #[test]
    fn packets_claiming_our_own_address_are_dropped() {
        let id = test_identity(0x01);
        let our_addr = *id.address.as_bytes();
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();
        let from: SocketAddr = "10.0.0.1:9993".parse().unwrap();
        node.trusted_paths.insert(from, 900);

        let mut pkt = [0u8; 64];
        pkt[8..13].copy_from_slice(&[0xfe, 0xfe, 0xfd, 0xfc, 0xfb]);
        pkt[13..18].copy_from_slice(&our_addr);
        pkt[27] = 0x01;
        assert!(node.receive_packet(&mut pkt, from, 1000).is_empty());
    }

    #[test]
    fn introductions_are_rate_limited_per_pair() {
        let id = test_identity(0x01);
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();
        let (a, b) = ([0x0a; 5], [0x0b; 5]);
        assert!(node.should_unite(&a, &b, 1000));
        assert!(!node.should_unite(&b, &a, 2000));
        assert!(node.should_unite(&a, &b, 1000 + ZT_MIN_UNITE_INTERVAL));
    }

    #[test]
    fn receive_packet_not_for_us_at_max_hops_is_dropped() {
        let id = test_identity(0x01);
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();

        // Same relay-eligible packet as the trusted-path relay test, but
        // already at the max hop count -- must be dropped, not forwarded again.
        let mut pkt = [0u8; 64];
        pkt[0..8].copy_from_slice(&1000u64.to_be_bytes()); // IV
        pkt[8..13].copy_from_slice(&[0xfe, 0xfe, 0xfd, 0xfc, 0xfb]); // dest = not us
        pkt[13..18].copy_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55]); // source
        pkt[18] = zerotier_protocol::constants::ZT_RELAY_MAX_HOPS; // already at max
        pkt[27] = 0x01; // verb = HELLO

        let from: SocketAddr = "10.0.0.1:9993".parse().unwrap();
        node.trusted_paths.insert(from, 900);
        let actions = node.receive_packet(&mut pkt, from, 1000);

        assert!(
            actions.is_empty(),
            "a relayed packet already at max hops must be dropped, not forwarded: {actions:?}"
        );
    }

    #[test]
    fn tick_hellos_the_root_at_startup() {
        let id = test_identity(0x01);
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();
        let root_paths: Vec<SocketAddr> = node
            .topology
            .roots
            .iter()
            .filter_map(|root| node.topology.get_peer(root))
            .flat_map(|peer| peer.paths.iter().map(|path| path.address))
            .collect();

        // No session with the root yet: the first tick says HELLO to it.
        let actions = node.tick(1000);
        assert!(
            actions.iter().any(|action| matches!(
                action,
                NodeAction::SendTo { data, address }
                    if root_paths.contains(address) && data[27] & 0x1f == Verb::Hello.to_byte()
            )),
            "expected a HELLO to the root, got {actions:?}"
        );
    }

    #[test]
    fn tick_pings_peer_needing_ping() {
        let id = test_identity(0x01);
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();

        // Add a peer with an active session
        let peer_id = test_identity(0x42);
        let peer_addr = *peer_id.address.as_bytes();
        node.topology.add_peer(peer_id);
        let peer = node.topology.get_peer_mut(&peer_addr).unwrap();
        peer.add_path("10.0.0.42:9993".parse().unwrap(), true, 1000);
        peer.state = PeerState::new_active([0u8; 48], 10, 1000, 1000);

        // Tick at time when peer needs ping (60s later)
        let actions = node.tick(1000 + ZT_PEER_PING_PERIOD);
        let has_send = actions
            .iter()
            .any(|a| matches!(a, NodeAction::SendTo { .. }));
        assert!(has_send, "tick should send HELLO to peer needing ping");
    }

    #[test]
    fn tick_marks_stale_peer() {
        let id = test_identity(0x01);
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();

        // Add a peer with an active session
        let peer_id = test_identity(0x42);
        let peer_addr = *peer_id.address.as_bytes();
        node.topology.add_peer(peer_id);
        let peer = node.topology.get_peer_mut(&peer_addr).unwrap();
        peer.add_path("10.0.0.42:9993".parse().unwrap(), true, 1000);
        peer.state = PeerState::new_active([0u8; 48], 10, 1000, 1000);

        // Tick at time when peer is stale (500s later)
        let _ = node.tick(1000 + ZT_PEER_ACTIVITY_TIMEOUT);
        let peer = node.topology.get_peer(&peer_addr).unwrap();
        assert!(
            !matches!(peer.state, PeerState::Active { .. }),
            "peer should leave Active after activity timeout"
        );
    }

    #[test]
    fn stale_peer_reconnect_uses_exponential_backoff() {
        let id = test_identity(0x01);
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();

        let peer_id = test_identity(0x42);
        let peer_addr = *peer_id.address.as_bytes();
        node.topology.add_peer(peer_id);
        let peer = node.topology.get_peer_mut(&peer_addr).unwrap();
        let socket: SocketAddr = "10.0.0.42:9993".parse().unwrap();
        peer.add_path(socket, true, 1000);
        peer.state = PeerState::Stale {
            last_active: 1000,
            retry_backoff_ms: 1000,
            next_retry_at: 2000,
        };

        let first = node.tick(2000);
        let first_retries = first
            .iter()
            .filter(
                |action| matches!(action, NodeAction::SendTo { address, .. } if *address == socket),
            )
            .count();
        assert_eq!(first_retries, 1, "stale peer should retry immediately");

        let second = node.tick(2999);
        let second_retries = second
            .iter()
            .filter(
                |action| matches!(action, NodeAction::SendTo { address, .. } if *address == socket),
            )
            .count();
        assert_eq!(second_retries, 0, "backoff should suppress early retry");

        let third = node.tick(4000);
        let third_retries = third
            .iter()
            .filter(
                |action| matches!(action, NodeAction::SendTo { address, .. } if *address == socket),
            )
            .count();
        assert_eq!(
            third_retries, 1,
            "retry should resume after backoff doubles"
        );
    }

    #[test]
    fn queued_config_request_sends_when_controller_becomes_reachable() {
        let id = test_identity(0x01);
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();
        node.topology.roots.clear();

        let controller = test_identity(0x55);
        let controller_address = *controller.address.as_bytes();
        let network_id = network_id_for_controller(controller_address);
        node.join_network(NetworkMembership::new(network_id, 2800));

        let first = node.tick(1000);
        assert!(
            !first.iter().any(|action| matches!(action, NodeAction::SendTo { address, .. } if *address == "10.0.0.55:9993".parse::<SocketAddr>().unwrap())),
            "request should stay queued while controller is unreachable"
        );
        assert!(
            node.find_network(network_id)
                .map(|net| net.pending_config_request)
                .unwrap_or(false),
            "missing config should queue a request"
        );

        add_active_peer(
            &mut node,
            controller,
            "10.0.0.55:9993".parse().unwrap(),
            [0x44; 48],
        );

        let second = node.tick(1001);
        let has_config_request = second
            .iter()
            .any(|action| matches!(action, NodeAction::SendTo { address, .. } if *address == "10.0.0.55:9993".parse::<SocketAddr>().unwrap()));
        assert!(
            has_config_request,
            "queued request should send as soon as controller becomes reachable: {:?}",
            second
        );
    }

    #[test]
    fn join_with_unknown_controller_requests_whois_via_roots() {
        let id = test_identity(0x01);
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();

        // Hosted-network shape: the controller is NOT a root and its identity
        // is unknown; only the planet roots are reachable.
        let controller = test_identity(0x55);
        let controller_address = *controller.address.as_bytes();
        let network_id = network_id_for_controller(controller_address);
        node.join_network(NetworkMembership::new(network_id, 2800));

        let whois_for_controller = |actions: &[NodeAction]| {
            actions.iter().any(|action| {
                matches!(action, NodeAction::WhoisNeeded { addresses } if addresses.contains(&controller_address))
            })
        };

        let first = node.tick(1000);
        assert!(
            whois_for_controller(&first),
            "joining a network with an unknown controller must request WHOIS: {:?}",
            first
        );

        // Within the retry interval the WHOIS must not be re-emitted.
        let second = node.tick(2000);
        assert!(
            !whois_for_controller(&second),
            "controller WHOIS should be rate-limited: {:?}",
            second
        );

        // After the retry interval elapses it is requested again.
        let third = node.tick(13_000);
        assert!(
            whois_for_controller(&third),
            "controller WHOIS should retry after the interval: {:?}",
            third
        );
    }

    #[test]
    fn handle_ok_network_config_request_applies_config_chunk() {
        let id = test_identity(0x01);
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();

        let controller = test_identity(0x55);
        let controller_socket: SocketAddr = "10.0.0.55:9993".parse().unwrap();
        let shared_secret = [0x11; 48];
        let controller_address =
            add_active_peer(&mut node, controller, controller_socket, shared_secret);
        let network_id = network_id_for_controller(controller_address);
        node.join_network(NetworkMembership::new(network_id, 2800));
        node.find_network_mut(network_id)
            .unwrap()
            .pending_config_request = true;

        let mut assigned_ip = [0u8; 7];
        let assigned_len = InetAddress::V4 {
            ip: [192, 168, 192, 10],
            port: 24,
        }
        .serialize(&mut assigned_ip);

        let mut dict = Dictionary::new();
        dict.add_text("n", "home");
        dict.add_int("mtu", 1400);
        dict.add_binary("I", assigned_ip[..assigned_len].to_vec());

        let config = NetworkConfigPayload {
            network_id,
            dict_data: dict.serialize(),
            flags: None,
            config_update_id: None,
            total_length: None,
            chunk_index: None,
            signature_type: None,
            signature: None,
        };
        let mut config_buf = [0u8; 512];
        let config_len = config.serialize(&mut config_buf);

        let ok = OkPayload {
            in_re_verb: Verb::NetworkConfigRequest,
            in_re_packet_id: 0x0102_0304_0506_0708,
            sub_payload: OkSubPayload::Generic {
                data: config_buf[..config_len].to_vec(),
            },
        };
        let mut ok_buf = [0u8; 1024];
        let ok_len = ok.serialize(&mut ok_buf).unwrap();
        let mut packet = crate::vl2::build_encrypted_verb_packet(
            0x1112_1314_1516_1718,
            &controller_address,
            node.identity.address.as_bytes(),
            Verb::Ok,
            &ok_buf[..ok_len],
            &shared_secret,
        )
        .unwrap();

        node.expected_replies.insert(0x0102_0304_0506_0708);
        let actions = node.receive_packet(&mut packet, controller_socket, 2000);

        assert!(actions.iter().any(|action| matches!(
            action,
            NodeAction::NetworkConfigured { network_id: configured, .. }
                if *configured == network_id
        )));

        let network = node.find_network(network_id).unwrap();
        assert_eq!(network.name, "home");
        assert_eq!(network.mtu, 1400);
        assert_eq!(
            network.assigned_ipv4,
            Some(Ipv4Addr::new(192, 168, 192, 10))
        );
        assert!(!network.pending_config_request);
    }

    fn build_network_config_packet(
        packet_id: u64,
        network_id: u64,
        dest: &[u8; 5],
        source: &[u8; 5],
        shared_secret: &[u8; 48],
        mtu: u16,
    ) -> Vec<u8> {
        let mut dict = Dictionary::new();
        dict.add_int("mtu", mtu as u64);

        let config = NetworkConfigPayload {
            network_id,
            dict_data: dict.serialize(),
            flags: None,
            config_update_id: None,
            total_length: None,
            chunk_index: None,
            signature_type: None,
            signature: None,
        };
        let mut config_buf = [0u8; 512];
        let config_len = config.serialize(&mut config_buf);

        crate::vl2::build_encrypted_verb_packet(
            packet_id,
            source,
            dest,
            Verb::NetworkConfig,
            &config_buf[..config_len],
            shared_secret,
        )
        .unwrap()
    }

    #[test]
    fn handle_network_config_from_controller_is_applied() {
        let id = test_identity(0x01);
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();

        let controller = test_identity(0x55);
        let controller_socket: SocketAddr = "10.0.0.55:9993".parse().unwrap();
        let shared_secret = [0x11; 48];
        let controller_address =
            add_active_peer(&mut node, controller, controller_socket, shared_secret);
        let network_id = network_id_for_controller(controller_address);
        node.join_network(NetworkMembership::new(network_id, 2800));

        let mut packet = build_network_config_packet(
            0x2122_2324_2526_2728,
            network_id,
            node.identity.address.as_bytes(),
            &controller_address,
            &shared_secret,
            1400,
        );

        let actions = node.receive_packet(&mut packet, controller_socket, 2000);
        assert!(
            actions.iter().any(|action| matches!(
                action,
                NodeAction::NetworkConfigured { network_id: configured, .. }
                    if *configured == network_id
            )),
            "a NETWORK_CONFIG from the real controller must be applied"
        );
        assert_eq!(node.find_network(network_id).unwrap().mtu, 1400);
    }

    #[test]
    fn handle_network_config_from_non_controller_is_rejected() {
        let id = test_identity(0x01);
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();

        let controller = test_identity(0x55);
        let controller_socket: SocketAddr = "10.0.0.55:9993".parse().unwrap();
        let shared_secret = [0x11; 48];
        let controller_address =
            add_active_peer(&mut node, controller, controller_socket, shared_secret);
        let network_id = network_id_for_controller(controller_address);
        node.join_network(NetworkMembership::new(network_id, 2800));

        // A different peer, NOT the network's controller, also has an active
        // session with this node and attempts to push a spoofed NETWORK_CONFIG.
        let impostor = test_identity(0x77);
        let impostor_socket: SocketAddr = "10.0.0.77:9993".parse().unwrap();
        let impostor_secret = [0x22; 48];
        let impostor_address =
            add_active_peer(&mut node, impostor, impostor_socket, impostor_secret);
        assert_ne!(impostor_address, controller_address);

        let mut packet = build_network_config_packet(
            0x3132_3334_3536_3738,
            network_id,
            node.identity.address.as_bytes(),
            &impostor_address,
            &impostor_secret,
            9000, // a different MTU than any legitimate config, to detect misapplication
        );

        let actions = node.receive_packet(&mut packet, impostor_socket, 2000);
        assert!(
            !actions
                .iter()
                .any(|action| matches!(action, NodeAction::NetworkConfigured { .. })),
            "a NETWORK_CONFIG from a non-controller peer must be rejected, not applied"
        );
        assert_ne!(
            node.find_network(network_id).unwrap().mtu,
            9000,
            "the spoofed MTU must not have been applied"
        );
    }

    #[test]
    fn handle_compressed_ok_network_config_request_applies_config_chunk() {
        let id = test_identity(0x01);
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();

        let controller = test_identity(0x55);
        let controller_socket: SocketAddr = "10.0.0.55:9993".parse().unwrap();
        let shared_secret = [0x11; 48];
        let controller_address =
            add_active_peer(&mut node, controller, controller_socket, shared_secret);
        let network_id = network_id_for_controller(controller_address);
        node.join_network(NetworkMembership::new(network_id, 2800));
        node.find_network_mut(network_id)
            .unwrap()
            .pending_config_request = true;

        let mut assigned_ip = [0u8; 7];
        let assigned_len = InetAddress::V4 {
            ip: [192, 168, 192, 11],
            port: 24,
        }
        .serialize(&mut assigned_ip);

        let mut dict = Dictionary::new();
        dict.add_int("mtu", 1450);
        dict.add_binary("I", assigned_ip[..assigned_len].to_vec());

        let config = NetworkConfigPayload {
            network_id,
            dict_data: dict.serialize(),
            flags: None,
            config_update_id: None,
            total_length: None,
            chunk_index: None,
            signature_type: None,
            signature: None,
        };
        let mut config_buf = [0u8; 512];
        let config_len = config.serialize(&mut config_buf);

        let ok = OkPayload {
            in_re_verb: Verb::NetworkConfigRequest,
            in_re_packet_id: 0x1112_1314_1516_1718,
            sub_payload: OkSubPayload::Generic {
                data: config_buf[..config_len].to_vec(),
            },
        };
        let mut ok_buf = [0u8; 1024];
        let ok_len = ok.serialize(&mut ok_buf).unwrap();
        let mut packet = build_compressed_encrypted_verb_packet(
            0x2122_2324_2526_2728,
            &controller_address,
            node.identity.address.as_bytes(),
            Verb::Ok,
            &ok_buf[..ok_len],
            &shared_secret,
        );

        node.expected_replies.insert(0x1112_1314_1516_1718);
        let actions = node.receive_packet(&mut packet, controller_socket, 2000);

        assert!(actions.iter().any(|action| matches!(
            action,
            NodeAction::NetworkConfigured { network_id: configured, .. }
                if *configured == network_id
        )));

        let network = node.find_network(network_id).unwrap();
        assert_eq!(network.mtu, 1450);
        assert_eq!(
            network.assigned_ipv4,
            Some(Ipv4Addr::new(192, 168, 192, 11))
        );
        assert!(!network.pending_config_request);
    }

    fn chunk_payload(
        network_id: u64,
        config_update_id: u64,
        total_length: u32,
        chunk_index: u32,
        dict_data: Vec<u8>,
    ) -> NetworkConfigPayload {
        NetworkConfigPayload {
            network_id,
            dict_data,
            flags: Some(0),
            config_update_id: Some(config_update_id),
            total_length: Some(total_length),
            chunk_index: Some(chunk_index),
            signature_type: Some(0),
            signature: Some(Vec::new()),
        }
    }

    #[test]
    fn assemble_network_config_rejects_oversized_total_length() {
        let id = test_identity(0x01);
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();

        let oversized = ZT_MAX_NETWORK_CONFIG_SIZE as u32 + 1;
        let result = node.assemble_network_config(chunk_payload(
            0x1234_5678_9abc_def0,
            1,
            oversized,
            0,
            vec![0u8; 4],
        ));

        assert!(result.is_none());
        assert!(node.pending_network_configs.is_empty());
    }

    #[test]
    fn assemble_network_config_rejects_zero_total_length() {
        let id = test_identity(0x01);
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();

        let result =
            node.assemble_network_config(chunk_payload(0x1234_5678_9abc_def0, 1, 0, 0, Vec::new()));

        assert!(result.is_none());
        assert!(node.pending_network_configs.is_empty());
    }

    #[test]
    fn assemble_network_config_rejects_chunk_exceeding_total_length() {
        let id = test_identity(0x01);
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();

        let result = node.assemble_network_config(chunk_payload(
            0x1234_5678_9abc_def0,
            1,
            10,
            8,
            vec![0u8; 4],
        ));

        assert!(result.is_none());
        assert!(node.pending_network_configs.is_empty());
    }

    #[test]
    fn assemble_network_config_reassembles_out_of_order_chunks() {
        let id = test_identity(0x01);
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();
        let network_id = 0x1234_5678_9abc_def0;
        let data: Vec<u8> = (0u8..10).collect();

        let first =
            node.assemble_network_config(chunk_payload(network_id, 1, 10, 5, data[5..10].to_vec()));
        assert!(first.is_none());
        assert_eq!(node.pending_network_configs.len(), 1);

        let second =
            node.assemble_network_config(chunk_payload(network_id, 1, 10, 0, data[0..5].to_vec()));
        let assembled = second.expect("chunks should reassemble once complete");
        assert_eq!(assembled.dict_data, data);
        assert!(node.pending_network_configs.is_empty());
    }

    #[test]
    fn assemble_network_config_duplicate_chunk_does_not_overcount() {
        let id = test_identity(0x01);
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();
        let network_id = 0x1234_5678_9abc_def0;
        let data: Vec<u8> = (0u8..10).collect();

        // Send the first half twice before completing with the second half.
        for _ in 0..2 {
            let result = node.assemble_network_config(chunk_payload(
                network_id,
                1,
                10,
                0,
                data[0..5].to_vec(),
            ));
            assert!(result.is_none());
        }
        assert_eq!(
            node.pending_network_configs[0].received_bytes, 5,
            "re-receiving the same bytes must not inflate received_bytes"
        );

        let completed = node
            .assemble_network_config(chunk_payload(network_id, 1, 10, 5, data[5..10].to_vec()))
            .expect("chunks should reassemble once complete");
        assert_eq!(completed.dict_data, data);
    }

    #[test]
    fn bootstrap_hello_and_first_config_request_use_distinct_packet_ids() {
        let id = test_identity(0x01);
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1000).unwrap();

        let bootstrap_hello = node
            .bootstrap(1000)
            .into_iter()
            .find_map(|action| match action {
                NodeAction::SendTo { data, .. } => Some(data),
                _ => None,
            })
            .expect("missing bootstrap HELLO packet");
        let bootstrap_header =
            PacketHeader::from_bytes(&bootstrap_hello).expect("bootstrap HELLO header");

        let controller = test_identity(0x55);
        let controller_socket: SocketAddr = "10.0.0.55:9993".parse().unwrap();
        let shared_secret = [0x11; 48];
        let controller_address =
            add_active_peer(&mut node, controller, controller_socket, shared_secret);
        let network_id = network_id_for_controller(controller_address);
        node.join_network(NetworkMembership::new(network_id, 2800));

        let config_request = node
            .tick(1005)
            .into_iter()
            .find_map(|action| match action {
                NodeAction::SendTo { data, address } if address == controller_socket => Some(data),
                _ => None,
            })
            .expect("missing NETWORK_CONFIG_REQUEST packet");
        let config_header =
            PacketHeader::from_bytes(&config_request).expect("NETWORK_CONFIG_REQUEST header");

        assert_ne!(
            bootstrap_header.packet_id(),
            config_header.packet_id(),
            "first post-bootstrap NETWORK_CONFIG_REQUEST must not reuse the bootstrap HELLO packet ID"
        );
    }

    #[test]
    fn tick_emits_official_network_config_request_metadata() {
        let id = test_identity(0x01);
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();

        let controller = test_identity(0x55);
        let controller_socket: SocketAddr = "10.0.0.55:9993".parse().unwrap();
        let shared_secret = [0x11; 48];
        let controller_address =
            add_active_peer(&mut node, controller, controller_socket, shared_secret);
        let network_id = network_id_for_controller(controller_address);
        node.join_network(NetworkMembership::new(network_id, 2800));

        let mut packet = node
            .tick(1000)
            .into_iter()
            .find_map(|action| match action {
                NodeAction::SendTo { data, address } if address == controller_socket => Some(data),
                _ => None,
            })
            .expect("missing NETWORK_CONFIG_REQUEST packet");

        salsa::dearmor_packet(&shared_secret, &mut packet).expect("request should decrypt");
        let request =
            NetworkConfigRequestPayload::deserialize(&packet[28..]).expect("request should parse");
        let dict = Dictionary::deserialize(&request.dict_data).expect("metadata should parse");
        let advertised_pv = alloc::format!("{:x}", MANYTIER_ADVERTISED_PROTOCOL_VERSION);

        assert_eq!(request.network_id, network_id);
        assert_eq!(dict.get_text("v"), Some("7"));
        assert_eq!(dict.get_text("vend"), Some("1"));
        assert_eq!(dict.get_text("pv"), Some(advertised_pv.as_str()));
        assert_eq!(dict.get_text("majv"), Some("1"));
        assert_eq!(dict.get_text("minv"), Some("e"));
        assert_eq!(dict.get_text("revv"), Some("2"));
        assert_eq!(dict.get_text("mr"), Some("400"));
        assert_eq!(dict.get_text("mc"), Some("80"));
        assert_eq!(dict.get_text("mcr"), Some("40"));
        assert_eq!(dict.get_text("mt"), Some("80"));
        assert_eq!(dict.get_text("f"), Some("0"));
        assert_eq!(dict.get_text("revr"), Some("1"));
        assert_eq!(
            dict.get_text("o"),
            Some(manytier_network_config_request_os_arch())
        );

        for legacy_key in [
            "rev",
            "mac",
            "id",
            "vmaj",
            "vmin",
            "vrev",
            "maxr",
            "maxc",
            "maxcr",
            "maxt",
            "arch",
            "vendor",
            "allowAutoAssign",
        ] {
            assert_eq!(
                dict.get_text(legacy_key),
                None,
                "legacy alias key {legacy_key} should not be emitted"
            );
        }
    }

    #[test]
    fn receive_whois_for_our_identity_sends_ok_response() {
        let id = test_identity(0x01);
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();

        let controller = test_identity(0x55);
        let controller_socket: SocketAddr = "10.0.0.55:9993".parse().unwrap();
        let shared_secret = [0x11; 48];
        let controller_address =
            add_active_peer(&mut node, controller, controller_socket, shared_secret);

        let mut payload = Vec::new();
        payload.extend_from_slice(node.identity.address.as_bytes());
        payload.extend_from_slice(&[0xaa, 0xbb]);

        let packet_id = 0x1112_1314_1516_1718;
        let mut packet = crate::vl2::build_encrypted_verb_packet(
            packet_id,
            &controller_address,
            node.identity.address.as_bytes(),
            Verb::Whois,
            &payload,
            &shared_secret,
        )
        .unwrap();

        let actions = node.receive_packet(&mut packet, controller_socket, 2000);
        assert!(
            !actions
                .iter()
                .any(|action| matches!(action, NodeAction::WhoisNeeded { .. })),
            "self WHOIS should be answered directly"
        );

        let response = actions
            .into_iter()
            .find_map(|action| match action {
                NodeAction::SendTo { data, address } if address == controller_socket => Some(data),
                _ => None,
            })
            .expect("expected OK(WHOIS) response");

        let packet = dearmor_for_test(&response, &shared_secret);
        assert_eq!(packet[27] & 0x1f, Verb::Ok.to_byte());

        let ok = OkPayload::deserialize(&packet[28..]).expect("OK payload should parse");
        assert_eq!(ok.in_re_verb, Verb::Whois);
        assert_eq!(ok.in_re_packet_id, packet_id);
        match ok.sub_payload {
            OkSubPayload::Whois { identities } => {
                assert_eq!(identities.len(), 1);
                assert_eq!(identities[0].address, node.identity.address);
                assert!(identities[0].secret.is_none());
            }
            other => panic!("expected WHOIS identities, got {other:?}"),
        }
    }

    #[test]
    fn receive_whois_mixed_known_and_unknown_addresses_answers_and_requests() {
        let id = test_identity(0x01);
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();

        let controller = test_identity(0x55);
        let controller_socket: SocketAddr = "10.0.0.55:9993".parse().unwrap();
        let shared_secret = [0x11; 48];
        let controller_address =
            add_active_peer(&mut node, controller, controller_socket, shared_secret);

        let unknown_address: [u8; 5] = [0x99, 0x88, 0x77, 0x66, 0x55];

        let mut payload = Vec::new();
        payload.extend_from_slice(node.identity.address.as_bytes());
        payload.extend_from_slice(&unknown_address);

        let packet_id = 0x2122_2324_2526_2728;
        let mut packet = crate::vl2::build_encrypted_verb_packet(
            packet_id,
            &controller_address,
            node.identity.address.as_bytes(),
            Verb::Whois,
            &payload,
            &shared_secret,
        )
        .unwrap();

        let actions = node.receive_packet(&mut packet, controller_socket, 2000);

        let whois_needed = actions
            .iter()
            .find_map(|action| match action {
                NodeAction::WhoisNeeded { addresses } => Some(addresses.clone()),
                _ => None,
            })
            .expect("expected WhoisNeeded for the unknown address");
        assert_eq!(whois_needed, alloc::vec![unknown_address]);

        let response = actions
            .into_iter()
            .find_map(|action| match action {
                NodeAction::SendTo { data, address } if address == controller_socket => Some(data),
                _ => None,
            })
            .expect("expected OK(WHOIS) response for the known (self) address");

        let packet = dearmor_for_test(&response, &shared_secret);
        let ok = OkPayload::deserialize(&packet[28..]).expect("OK payload should parse");
        match ok.sub_payload {
            OkSubPayload::Whois { identities } => {
                assert_eq!(identities.len(), 1);
                assert_eq!(identities[0].address, node.identity.address);
            }
            other => panic!("expected WHOIS identities, got {other:?}"),
        }
    }

    #[test]
    fn receive_whois_with_no_addresses_emits_no_actions() {
        let id = test_identity(0x01);
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();

        let controller = test_identity(0x55);
        let controller_socket: SocketAddr = "10.0.0.55:9993".parse().unwrap();
        let shared_secret = [0x11; 48];
        let controller_address =
            add_active_peer(&mut node, controller, controller_socket, shared_secret);

        // Empty WHOIS request payload: no addresses to look up.
        let payload: Vec<u8> = Vec::new();

        let packet_id = 0x3132_3334_3536_3738;
        let mut packet = crate::vl2::build_encrypted_verb_packet(
            packet_id,
            &controller_address,
            node.identity.address.as_bytes(),
            Verb::Whois,
            &payload,
            &shared_secret,
        )
        .unwrap();

        let actions = node.receive_packet(&mut packet, controller_socket, 2000);
        assert!(
            !actions
                .iter()
                .any(|action| matches!(action, NodeAction::WhoisNeeded { .. })),
            "empty WHOIS request must not trigger a WhoisNeeded action"
        );
        assert!(
            !actions
                .iter()
                .any(|action| matches!(action, NodeAction::SendTo { .. })),
            "empty WHOIS request must not trigger an OK(WHOIS) response"
        );
    }

    #[test]
    fn encrypted_packet_from_unknown_source_via_root_requests_whois() {
        let id = test_identity(0x24);
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();

        let root_addr = node.topology.roots[0];
        let root_socket = node
            .topology
            .get_peer(&root_addr)
            .and_then(|peer| peer.paths.first())
            .map(|path| path.address)
            .expect("synthetic planet should provide a root path");

        let unknown_peer = test_identity(0x66);
        let unknown_addr = *unknown_peer.address.as_bytes();
        let mut packet = crate::vl2::build_encrypted_verb_packet(
            0x0102_0304_0506_0708,
            &unknown_addr,
            node.identity.address.as_bytes(),
            Verb::RemoteTrace,
            &[0xaa, 0xbb, 0xcc],
            &[0x11; 48],
        )
        .expect("packet should build");

        let actions = node.receive_packet(&mut packet, root_socket, 2000);
        let requested = actions.iter().find_map(|action| match action {
            NodeAction::WhoisNeeded { addresses } => Some(addresses.clone()),
            _ => None,
        });

        assert_eq!(requested, Some(vec![unknown_addr]));
    }

    #[test]
    fn whois_response_replays_pending_encrypted_packet_from_root() {
        let mut rng = XorShift17_11(0x1810_0001);
        let id = Identity::generate(&mut rng).unwrap();
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();

        let root_addr = node.topology.roots[0];
        let root_socket = node
            .topology
            .get_peer(&root_addr)
            .and_then(|peer| peer.paths.first())
            .map(|path| path.address)
            .expect("synthetic planet should provide a root path");
        let root_shared = node
            .shared_secret_for_peer(&root_addr)
            .expect("root should have a derivable shared secret");

        let unknown_peer = Identity::generate(&mut rng).unwrap();
        let unknown_addr = *unknown_peer.address.as_bytes();
        let unknown_shared = zerotier_crypto::key_agreement::key_agree(
            &node
                .identity
                .secret
                .as_ref()
                .expect("test identity should include a secret")
                .dh,
            &x25519_dalek::PublicKey::from(unknown_peer.public_key.dh),
        );

        let network_id = 0x0123_4567_89ab_cdef;
        let dict_data = b"v=7\n".to_vec();
        let request = NetworkConfigRequestPayload {
            network_id,
            dict_data: dict_data.clone(),
        };
        let mut request_buf = [0u8; 128];
        let request_len = request.serialize(&mut request_buf);
        let mut pending_packet = crate::vl2::build_encrypted_verb_packet(
            0x0102_0304_0506_0708,
            &unknown_addr,
            node.identity.address.as_bytes(),
            Verb::NetworkConfigRequest,
            &request_buf[..request_len],
            &unknown_shared,
        )
        .expect("packet should build");

        let actions = node.receive_packet(&mut pending_packet, root_socket, 2000);
        let requested = actions.iter().find_map(|action| match action {
            NodeAction::WhoisNeeded { addresses } => Some(addresses.clone()),
            _ => None,
        });
        assert_eq!(requested, Some(vec![unknown_addr]));
        assert_eq!(node.pending_encrypted_packets.len(), 1);

        let mut unknown_public = unknown_peer.clone();
        unknown_public.secret = None;
        let ok = OkPayload {
            in_re_verb: Verb::Whois,
            in_re_packet_id: 0x1112_1314_1516_1718,
            sub_payload: OkSubPayload::Whois {
                identities: vec![unknown_public],
            },
        };
        let mut ok_buf = [0u8; 512];
        let ok_len = ok
            .serialize(&mut ok_buf)
            .expect("OK payload should serialize");
        let mut ok_packet = crate::vl2::build_encrypted_verb_packet(
            0x2122_2324_2526_2728,
            &root_addr,
            node.identity.address.as_bytes(),
            Verb::Ok,
            &ok_buf[..ok_len],
            &root_shared,
        )
        .expect("OK(WHOIS) packet should build");

        node.expected_replies.insert(0x1112_1314_1516_1718);
        let actions = node.receive_packet(&mut ok_packet, root_socket, 3000);

        let replayed_request = actions
            .iter()
            .find_map(|action| match action {
                NodeAction::NetworkConfigRequested {
                    requester_address,
                    network_id,
                    dict_data,
                    from,
                    ..
                } if requester_address == &unknown_addr => {
                    Some((*network_id, dict_data.clone(), *from))
                }
                _ => None,
            })
            .expect("WHOIS resolution should replay the buffered encrypted packet");
        assert_eq!(replayed_request.0, network_id);
        assert_eq!(replayed_request.1, dict_data);
        assert_eq!(replayed_request.2, root_socket);
        assert!(
            actions
                .iter()
                .any(|action| matches!(action, NodeAction::SendTo { address, .. } if *address == root_socket)),
            "WHOIS resolution should still queue a HELLO via the root"
        );
        assert!(node.pending_encrypted_packets.is_empty());
    }

    #[test]
    fn tick_refreshes_config_before_com_expiry() {
        let id = test_identity(0x01);
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();

        let controller = test_identity(0x55);
        let controller_address = add_active_peer(
            &mut node,
            controller,
            "10.0.0.55:9993".parse().unwrap(),
            [0x11; 48],
        );
        let network_id = network_id_for_controller(controller_address);
        let mut membership = NetworkMembership::new(network_id, 2800);
        membership.our_com = Some(make_com(
            network_id,
            1_000,
            *node.identity.address.as_bytes(),
        ));
        node.join_network(membership);

        let actions = node.tick(301_000);
        let has_config_request = actions.iter().any(|action| {
            let NodeAction::SendTo { data, address } = action else {
                return false;
            };
            if *address != "10.0.0.55:9993".parse::<SocketAddr>().unwrap() {
                return false;
            }
            let packet = dearmor_for_test(data, &[0x11; 48]);
            (packet[27] & 0x7f) == Verb::NetworkConfigRequest.to_byte()
        });

        assert!(
            has_config_request,
            "expected config refresh request to controller"
        );
    }

    #[test]
    fn a_configured_network_asks_for_its_config_again_after_a_minute() {
        let id = test_identity(0x01);
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();

        let controller = test_identity(0x55);
        let controller_socket: SocketAddr = "10.0.0.55:9993".parse().unwrap();
        let controller_address =
            add_active_peer(&mut node, controller, controller_socket, [0x11; 48]);
        let network_id = network_id_for_controller(controller_address);
        let mut membership = NetworkMembership::new(network_id, 2800);
        membership.our_com = Some(make_com(
            network_id,
            100_000,
            *node.identity.address.as_bytes(),
        ));
        membership.pending_config_request = false;
        membership.last_config_request = 100_000;
        node.join_network(membership);

        let asks = |actions: &[NodeAction]| {
            actions.iter().any(|action| {
                let NodeAction::SendTo { data, address } = action else {
                    return false;
                };
                *address == controller_socket
                    && (dearmor_for_test(data, &[0x11; 48])[27] & 0x7f)
                        == Verb::NetworkConfigRequest.to_byte()
            })
        };

        // The certificate is good for minutes yet, but the controller may
        // have changed the network since: ask again once a minute.
        assert!(!asks(&node.flush_config_requests(140_000)));
        assert!(asks(&node.flush_config_requests(161_000)));
    }

    #[test]
    fn tick_evicts_stale_fragments() {
        let id = test_identity(0x01);
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();

        // A fragment whose head never arrives is dropped by the next tick
        // after ZT_PATH_HEARTBEAT_PERIOD, so a late head cannot complete it.
        assert!(node.reassembly.insert(7, 1, 2, vec![0xaa], 1_000).is_none());
        node.tick(1_000 + ZT_PATH_HEARTBEAT_PERIOD);
        assert!(node
            .reassembly
            .insert_head(7, vec![0xbb], 1_000 + ZT_PATH_HEARTBEAT_PERIOD)
            .is_none());

        // Without the eviction the same pair completes.
        assert!(node.reassembly.insert(8, 1, 2, vec![0xaa], 1_000).is_none());
        assert!(node.reassembly.insert_head(8, vec![0xbb], 1_000).is_some());
    }

    #[test]
    fn tick_sends_multicast_like_and_gather_for_local_groups() {
        let id = test_identity(0x01);
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();

        let peer = test_identity(0x42);
        let peer_address = add_active_peer(
            &mut node,
            peer,
            "10.0.0.42:9993".parse().unwrap(),
            [0x22; 48],
        );
        let network_id = 0xff00000000abcdef;
        let membership =
            make_membership_with_peer(network_id, *node.identity.address.as_bytes(), peer_address);
        node.join_network(membership);

        let actions = node.tick(45_000);
        let peer_packets: Vec<_> = actions
            .iter()
            .filter_map(|action| match action {
                NodeAction::SendTo { data, address }
                    if *address == "10.0.0.42:9993".parse::<SocketAddr>().unwrap() =>
                {
                    Some(dearmor_for_test(data, &[0x22; 48]))
                }
                _ => None,
            })
            .collect();

        assert!(
            peer_packets
                .iter()
                .any(|packet| packet[27] == Verb::MulticastLike.to_byte()),
            "expected a MULTICAST_LIKE advertisement"
        );
        assert!(
            peer_packets
                .iter()
                .any(|packet| packet[27] == Verb::MulticastGather.to_byte()),
            "expected a MULTICAST_GATHER request"
        );
    }

    #[test]
    fn multicast_like_and_gather_round_trip_converges_membership() {
        let planet = make_synthetic_planet();
        let mut node_a = Node::new(test_identity(0x01), &planet, 1).unwrap();
        let mut node_b = Node::new(test_identity(0x02), &planet, 1).unwrap();

        let shared_secret = [0x33; 48];
        let node_a_socket: SocketAddr = "10.0.0.1:9993".parse().unwrap();
        let node_b_socket: SocketAddr = "10.0.0.2:9993".parse().unwrap();
        let node_a_address = *node_a.identity.address.as_bytes();
        let node_b_address = *node_b.identity.address.as_bytes();

        add_active_peer(
            &mut node_a,
            test_identity(0x02),
            node_b_socket,
            shared_secret,
        );
        add_active_peer(
            &mut node_b,
            test_identity(0x01),
            node_a_socket,
            shared_secret,
        );

        let network_id = 0xfe00000000abcdef;
        node_a.join_network(make_membership_with_peer(
            network_id,
            node_a_address,
            node_b_address,
        ));
        node_b.join_network(make_membership_with_peer(
            network_id,
            node_b_address,
            node_a_address,
        ));
        certify(&mut node_a, network_id, &[node_b_address]);
        certify(&mut node_b, network_id, &[node_a_address]);

        let outbound = node_a.tick(45_000);
        let mut responses = Vec::new();
        for action in outbound {
            let NodeAction::SendTo { data, address } = action else {
                continue;
            };
            if address != node_b_socket {
                continue;
            }
            let mut packet = data;
            responses.extend(node_b.receive_packet(&mut packet, node_a_socket, 45_000));
        }

        let node_b_subscribers = node_b.multicast_manager.get_subscribers(
            network_id, &[0xff; 6], 0, // the broadcast group
            10,
        );
        assert!(
            node_b_subscribers.contains(&node_a_address),
            "peer B should learn peer A's multicast LIKE advertisement"
        );

        for action in responses {
            let NodeAction::SendTo { data, address } = action else {
                continue;
            };
            if address != node_a_socket {
                continue;
            }
            let mut packet = data;
            let _ = node_a.receive_packet(&mut packet, node_b_socket, 45_100);
        }

        let node_a_subscribers = node_a.multicast_manager.get_subscribers(
            network_id, &[0xff; 6], 0, // the broadcast group
            10,
        );
        assert!(
            node_a_subscribers.contains(&node_b_address),
            "peer A should learn peer B's multicast membership from GATHER response"
        );
    }

    #[test]
    fn handle_rendezvous_generates_hello() {
        let id = test_identity(0x01);
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();

        // Give node a secret key for building HELLOs
        let mut secret_bytes = [0u8; 64];
        for (i, b) in secret_bytes.iter_mut().enumerate() {
            *b = (i as u8).wrapping_add(0x55);
        }
        node.identity.secret =
            Some(zerotier_crypto::identity::SecretKey::from_bytes(&secret_bytes).unwrap());

        // RENDEZVOUS is only honoured from a root, for a peer we know.
        let root_addr = node.topology.roots[0];
        let other = test_identity(0x99);
        let other_addr = *other.address.as_bytes();
        node.topology.add_peer(other);

        // Build a fake RENDEZVOUS packet
        let rendezvous = RendezvousPayload {
            flags: 0,
            peer_address: other_addr,
            address: zerotier_protocol::inet_address::InetAddress::V4 {
                ip: [10, 0, 0, 99],
                port: 9993,
            },
        };
        let mut payload_buf = [0u8; 64];
        let payload_len = rendezvous.serialize(&mut payload_buf);

        // Build full packet with header
        let mut pkt = [0u8; 128];
        pkt[0..8].copy_from_slice(&1000u64.to_be_bytes()); // IV
        pkt[8..13].copy_from_slice(node.identity.address.as_bytes()); // dest = us
        pkt[13..18].copy_from_slice(&root_addr); // source
        pkt[18] = 0; // flags
        pkt[27] = Verb::Rendezvous.to_byte();
        pkt[28..28 + payload_len].copy_from_slice(&payload_buf[..payload_len]);

        let from: SocketAddr = "192.168.1.1:9993".parse().unwrap();
        node.handle_rendezvous(&pkt[..28 + payload_len], from, 2000);
        let actions = node.drain_actions();

        // Should generate a SendTo with HELLO to the rendezvous target
        let has_hello = actions.iter().any(|a| match a {
            NodeAction::SendTo { address, .. } => {
                *address == "10.0.0.99:9993".parse::<SocketAddr>().unwrap()
            }
            _ => false,
        });
        assert!(
            has_hello,
            "RENDEZVOUS should trigger HELLO to indicated address"
        );
    }

    #[test]
    fn promote_path_on_direct_packet() {
        let id = test_identity(0x01);
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();

        // Add a peer with a relay path
        let peer_id = test_identity(0x42);
        let peer_addr = *peer_id.address.as_bytes();
        node.topology.add_peer(peer_id);
        let peer = node.topology.get_peer_mut(&peer_addr).unwrap();
        let direct_addr: SocketAddr = "10.0.0.42:9993".parse().unwrap();
        peer.add_path(direct_addr, false, 1000); // relay path
        peer.state = PeerState::new_active([0u8; 48], 10, 1000, 1000);

        // Simulate promote_path directly
        let peer = node.topology.get_peer_mut(&peer_addr).unwrap();
        peer.promote_path(direct_addr, 2000);
        assert!(peer.paths[0].is_direct);
    }

    #[test]
    fn parses_network_mtu_from_dict_data() {
        let mut dict = Dictionary::new();
        dict.add_int("mtu", 1280);

        assert_eq!(network_mtu_from_dict_data(&dict.serialize()), Some(1280));
    }

    #[test]
    fn apply_network_config_updates_membership_mtu() {
        let id = test_identity(0x01);
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();
        let network_id = 0xff00000000abcdef;
        node.join_network(NetworkMembership::new(network_id, 2800));

        let mut dict = Dictionary::new();
        dict.add_int("mtu", 1400);
        node.apply_network_config(network_id, &dict.serialize());

        assert_eq!(node.find_network(network_id).unwrap().mtu, 1400);
    }

    #[test]
    fn apply_network_config_reads_legacy_static_ip_and_binary_com() {
        let id = test_identity(0x01);
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();
        let network_id = 0xff00000000abcdef;
        node.join_network(NetworkMembership::new(network_id, 2800));

        let com = make_com(network_id, 42, *node.identity.address.as_bytes());
        let mut com_buf = [0u8; 256];
        let com_len = com.serialize(&mut com_buf);

        let mut dict = Dictionary::new();
        dict.add_text("v4s", "192.168.192.15/24");
        dict.add_binary("C", com_buf[..com_len].to_vec());
        node.apply_network_config(network_id, &dict.serialize());

        let network = node.find_network(network_id).unwrap();
        assert_eq!(
            network.assigned_ipv4,
            Some(Ipv4Addr::new(192, 168, 192, 15))
        );
        assert_eq!(network.our_com, Some(com));
    }

    // ---------------------------------------------------------------
    // Strict HELLO MAC verification.
    // ---------------------------------------------------------------
    // Tests:
    //  1. handle_hello_valid_mac_adds_active_peer: a well-formed HELLO
    //     built with the sender's DH key is accepted and promotes the
    //     peer to PeerState::Active on the controller side.
    //  2. handle_hello_tampered_mac_is_dropped: flipping a MAC byte
    //     causes handle_hello to drop the packet: the peer is NOT
    //     promoted to Active.
    //  3. handle_hello_without_local_secret_drops: when the receiving
    //     Node has no identity secret, the HELLO is dropped (no peer
    //     added, no Active state).

    struct XorShift17_11(u64);
    impl rand_core::RngCore for XorShift17_11 {
        fn next_u32(&mut self) -> u32 {
            self.next_u64() as u32
        }
        fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            let mut pos = 0;
            while pos < dest.len() {
                let val = self.next_u64().to_le_bytes();
                let n = core::cmp::min(8, dest.len() - pos);
                dest[pos..pos + n].copy_from_slice(&val[..n]);
                pos += n;
            }
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }

    fn build_hello_verification_env(seed: u64) -> (Identity, Identity, [u8; 48], Vec<u8>) {
        let mut rng = XorShift17_11(seed);
        let client = Identity::generate(&mut rng).unwrap();
        let controller = Identity::generate(&mut rng).unwrap();

        let client_secret = client.secret.as_ref().unwrap();
        let controller_pub = x25519_dalek::PublicKey::from(controller.public_key.dh);
        let shared_secret =
            zerotier_crypto::key_agreement::key_agree(&client_secret.dh, &controller_pub);

        let mut buf = [0u8; 512];
        let (len, _pkt_id) = RootManager::build_hello(
            &client,
            controller.address.as_bytes(),
            "127.0.0.1:9993".parse().unwrap(),
            1000,
            0x7000,
            &shared_secret,
            &mut buf,
            zerotier_protocol::constants::WORLD_ID_EARTH,
            0,
            &[],
        )
        .unwrap();

        (client, controller, shared_secret, buf[..len].to_vec())
    }

    #[test]
    fn handle_hello_valid_mac_adds_active_peer() {
        let (client, controller, _shared, hello_bytes) = build_hello_verification_env(42);

        let planet = make_synthetic_planet();
        let mut node = Node::new(controller, &planet, 1).unwrap();
        let client_addr = *client.address.as_bytes();
        let from: SocketAddr = "10.0.0.2:9993".parse().unwrap();

        let mut data = hello_bytes.clone();
        node.receive_packet(&mut data, from, 2000);

        let peer = node
            .topology
            .get_peer(&client_addr)
            .expect("peer must be added on valid HELLO");
        assert!(
            matches!(peer.state, PeerState::Active { .. }),
            "peer must be promoted to Active after a valid HELLO, got {:?}",
            peer.state
        );
    }

    #[test]
    fn handle_hello_known_address_with_different_key_is_still_validated() {
        let (client, controller, _shared, hello_bytes) = build_hello_verification_env(44);

        let planet = make_synthetic_planet();
        let mut node = Node::new(controller.clone(), &planet, 1).unwrap();
        let client_addr = *client.address.as_bytes();
        let from: SocketAddr = "10.0.0.2:9993".parse().unwrap();

        // Learn the genuine identity first (validated on this first HELLO).
        let mut data = hello_bytes.clone();
        node.receive_packet(&mut data, from, 2000);
        assert!(node.topology.get_peer(&client_addr).is_some());

        // Impostor: same address, different key. The MAC verifies, so only
        // address validation can reject it.
        let mut rng = XorShift17_11(4444);
        let impostor = Identity::generate(&mut rng).unwrap();
        let forged = Identity {
            address: client.address,
            public_key: impostor.public_key.clone(),
            secret: impostor.secret.clone(),
        };
        let forged_secret = forged.secret.as_ref().unwrap();
        let controller_pub = x25519_dalek::PublicKey::from(controller.public_key.dh);
        let forged_shared =
            zerotier_crypto::key_agreement::key_agree(&forged_secret.dh, &controller_pub);
        let mut buf = [0u8; 512];
        let (len, _) = RootManager::build_hello(
            &forged,
            controller.address.as_bytes(),
            "127.0.0.1:9993".parse().unwrap(),
            3000,
            0x7000,
            &forged_shared,
            &mut buf,
            zerotier_protocol::constants::WORLD_ID_EARTH,
            0,
            &[],
        )
        .unwrap();
        let mut forged_hello = buf[..len].to_vec();
        node.receive_packet(&mut forged_hello, from, 4000);

        let peer = node.topology.get_peer(&client_addr).unwrap();
        assert_eq!(
            peer.identity.public_key.to_bytes(),
            client.public_key.to_bytes(),
            "a forged key for a known address must not replace the validated identity"
        );

        // A repeat of the genuine HELLO is still accepted.
        let mut data = hello_bytes.clone();
        node.receive_packet(&mut data, from, 5000);
        let peer = node.topology.get_peer(&client_addr).unwrap();
        assert!(matches!(peer.state, PeerState::Active { .. }));
    }

    #[test]
    fn tick_pushes_local_endpoints_to_active_network_peers() {
        let mut rng = XorShift17_11(0x5051);
        let id = Identity::generate(&mut rng).unwrap();
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();
        let our_addr = *node.identity.address.as_bytes();

        let peer_socket: SocketAddr = "203.0.113.7:9993".parse().unwrap();
        let shared_secret = [0x11; 48];
        let peer_addr = add_active_peer(&mut node, test_identity(0x71), peer_socket, shared_secret);
        let network_id = 0xa0b1_c2d3_e400_0001_u64;
        node.join_network(make_membership_with_peer(network_id, our_addr, peer_addr));
        node.set_local_addresses(vec![
            "192.168.1.218:9993".parse().unwrap(),
            "192.168.1.218:9993".parse().unwrap(),
        ]);
        assert_eq!(node.local_addresses.len(), 1, "duplicates are collapsed");

        let is_push = |action: &NodeAction| match action {
            NodeAction::SendTo { data, address } if *address == peer_socket => {
                let mut packet = data.clone();
                salsa::dearmor_packet(&shared_secret, &mut packet).is_ok()
                    && Verb::from_byte(packet[27] & 0x1f) == Some(Verb::PushDirectPaths)
            }
            _ => false,
        };
        let actions = node.tick(2_000);
        assert!(
            actions.iter().any(is_push),
            "expected a PUSH_DIRECT_PATHS to the network peer, got {actions:?}"
        );
        assert_eq!(
            node.topology
                .get_peer(&peer_addr)
                .unwrap()
                .last_direct_path_push,
            2_000
        );

        // Not repeated before the push interval elapses.
        let again = node.tick(2_000 + ZT_DIRECT_PATH_PUSH_INTERVAL / 2);
        assert!(!again.iter().any(is_push), "push must be rate limited");
    }

    #[test]
    fn pushed_direct_paths_are_probed_with_hello_not_trusted() {
        let mut rng = XorShift17_11(0x5052);
        let id = Identity::generate(&mut rng).unwrap();
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();
        let our_addr = *node.identity.address.as_bytes();

        let relay_socket: SocketAddr = "203.0.113.7:9993".parse().unwrap();
        let shared_secret = [0x11; 48];
        let peer_addr =
            add_active_peer(&mut node, test_identity(0x72), relay_socket, shared_secret);

        let lan: SocketAddr = "192.168.1.50:9993".parse().unwrap();
        let payload = zerotier_protocol::verbs::push_direct::PushDirectPathsPayload {
            paths: vec![zerotier_protocol::verbs::push_direct::DirectPath {
                flags: 0,
                address: InetAddress::from_socket_addr(lan),
            }],
        };
        let mut buf = [0u8; 128];
        let len = payload.serialize(&mut buf);
        let mut packet = crate::vl2::build_encrypted_verb_packet(
            0x0102_0304_0506_0708,
            &peer_addr,
            &our_addr,
            Verb::PushDirectPaths,
            &buf[..len],
            &shared_secret,
        )
        .unwrap();

        let actions = node.receive_packet(&mut packet, relay_socket, 5_000);
        let probed = actions.iter().any(|action| {
            matches!(
                action,
                NodeAction::SendTo { data, address }
                    if *address == lan && Verb::from_byte(data[27] & 0x1f) == Some(Verb::Hello)
            )
        });
        assert!(
            probed,
            "pushed endpoint must be probed with a HELLO, got {actions:?}"
        );
        let peer = node.topology.get_peer(&peer_addr).unwrap();
        assert!(
            !peer.paths.iter().any(|path| path.address == lan),
            "a pushed endpoint must not become a path before the peer answers on it"
        );
        assert!(peer.paths.iter().any(|path| path.address == relay_socket));
    }

    #[test]
    fn relayed_hello_records_a_relay_path_not_a_direct_one() {
        let (client, controller, _shared, hello_bytes) = build_hello_verification_env(45);
        let planet = make_synthetic_planet();
        let mut node = Node::new(controller, &planet, 1).unwrap();
        let client_addr = *client.address.as_bytes();
        let relay: SocketAddr = "198.51.100.9:9993".parse().unwrap();

        // The same HELLO forwarded by a root arrives with hops = 1.
        let mut relayed = hello_bytes.clone();
        relayed[18] |= 1;
        node.receive_packet(&mut relayed, relay, 2000);
        let peer = node.topology.get_peer(&client_addr).expect("peer added");
        let path = peer
            .paths
            .iter()
            .find(|path| path.address == relay)
            .expect("relay path recorded so we can answer through the root");
        assert!(
            !path.is_direct,
            "a relayed packet must not create a direct path"
        );

        // Delivered directly (hops = 0) from the peer's own address it is direct.
        let direct_from: SocketAddr = "192.168.1.110:9993".parse().unwrap();
        let mut direct = hello_bytes.clone();
        node.receive_packet(&mut direct, direct_from, 3000);
        let peer = node.topology.get_peer(&client_addr).unwrap();
        let path = peer
            .paths
            .iter()
            .find(|path| path.address == direct_from)
            .expect("direct path recorded");
        assert!(path.is_direct);
        assert_eq!(
            peer.best_path(3000).map(|path| path.address),
            Some(direct_from),
            "the direct path must be preferred over the relay"
        );
    }

    #[test]
    fn handle_hello_tampered_mac_is_dropped() {
        let (client, controller, _shared, hello_bytes) = build_hello_verification_env(43);

        let planet = make_synthetic_planet();
        let mut node = Node::new(controller, &planet, 1).unwrap();
        let client_addr = *client.address.as_bytes();
        let from: SocketAddr = "10.0.0.2:9993".parse().unwrap();

        // MAC field lives at bytes 19..27. Flip the first MAC byte.
        let mut data = hello_bytes.clone();
        data[19] ^= 0xff;

        node.receive_packet(&mut data, from, 2000);

        // Strict MAC verification MUST drop this HELLO: no peer promoted
        // to Active.
        if let Some(peer) = node.topology.get_peer(&client_addr) {
            assert!(
                !matches!(peer.state, PeerState::Active { .. }),
                "peer must NOT be Active after a tampered HELLO MAC, got {:?}",
                peer.state
            );
        }
    }

    #[test]
    fn handle_hello_without_local_secret_drops() {
        let (client, controller, _shared, hello_bytes) = build_hello_verification_env(44);

        // Strip the controller's secret so the DH verification path has
        // nothing to verify against; strict behavior is to drop.
        let controller_no_secret = Identity {
            address: controller.address,
            public_key: controller.public_key.clone(),
            secret: None,
        };

        let planet = make_synthetic_planet();
        let mut node = Node::new(controller_no_secret, &planet, 1).unwrap();
        let client_addr = *client.address.as_bytes();
        let from: SocketAddr = "10.0.0.2:9993".parse().unwrap();

        let mut data = hello_bytes.clone();
        node.receive_packet(&mut data, from, 2000);

        if let Some(peer) = node.topology.get_peer(&client_addr) {
            assert!(
                !matches!(peer.state, PeerState::Active { .. }),
                "peer must NOT be Active when local node has no identity secret, got {:?}",
                peer.state
            );
        }
    }

    #[test]
    fn cipher_suite_3_roundtrip() {
        let id = test_identity(0x01);
        let planet = make_synthetic_planet();
        let mut node = Node::new(id.clone(), &planet, 1).unwrap();

        let peer_id = test_identity(0x42);
        let shared_secret = [0xABu8; 48];
        let peer_address = add_active_peer(
            &mut node,
            peer_id,
            "10.0.0.42:9993".parse().unwrap(),
            shared_secret,
        );

        let k0_full = zerotier_crypto::kbkdf::derive_k0(&shared_secret);
        let k1_full = zerotier_crypto::kbkdf::derive_k1(&shared_secret);
        let mut k0 = [0u8; 32];
        let mut k1 = [0u8; 32];
        k0.copy_from_slice(&k0_full[..32]);
        k1.copy_from_slice(&k1_full[..32]);

        let our_address = *id.address.as_bytes();
        let payload = b"hello world payload data";
        let mut packet = vec![0u8; 28 + payload.len()];
        packet[0..8].copy_from_slice(&42u64.to_be_bytes());
        packet[8..13].copy_from_slice(&our_address);
        packet[13..18].copy_from_slice(&peer_address);
        packet[18] = CIPHER_SUITE_AES_GMAC_SIV << 3;
        packet[27] = Verb::Frame.to_byte();
        packet[28..].copy_from_slice(payload);

        let original_payload = packet[28..].to_vec();

        let aad = build_aes_aad(&packet);
        aes_gmac_siv::armor_packet(&k0, &k1, &mut packet, &aad).unwrap();

        assert_ne!(
            &packet[28..],
            &original_payload[..],
            "payload must be encrypted"
        );

        let ok = node.dearmor(
            &mut packet,
            &peer_address,
            CIPHER_SUITE_AES_GMAC_SIV,
            Verb::Frame.to_byte(),
        );
        assert!(ok, "dearmor with cipher suite 3 must succeed");
        assert_eq!(
            &packet[28..],
            &original_payload[..],
            "payload must be decrypted correctly"
        );
    }

    #[test]
    fn cipher_suite_1_regression_with_48_byte_secret() {
        let id = test_identity(0x01);
        let planet = make_synthetic_planet();
        let mut node = Node::new(id.clone(), &planet, 1).unwrap();

        let peer_id = test_identity(0x42);
        let shared_secret = [0xCDu8; 48];
        let peer_address = add_active_peer(
            &mut node,
            peer_id,
            "10.0.0.42:9993".parse().unwrap(),
            shared_secret,
        );

        let our_address = *id.address.as_bytes();
        let payload = b"salsa20 regression test";
        let mut packet = vec![0u8; 28 + payload.len()];
        packet[0..8].copy_from_slice(&99u64.to_be_bytes());
        packet[8..13].copy_from_slice(&our_address);
        packet[13..18].copy_from_slice(&peer_address);
        packet[18] = CIPHER_SUITE_C25519_POLY1305_SALSA2012 << 3;
        packet[27] = Verb::Frame.to_byte();
        packet[28..].copy_from_slice(payload);

        let original_payload = packet[28..].to_vec();
        salsa::armor_packet(&shared_secret, &mut packet, true).unwrap();

        let ok = node.dearmor(
            &mut packet,
            &peer_address,
            CIPHER_SUITE_C25519_POLY1305_SALSA2012,
            Verb::Frame.to_byte(),
        );
        assert!(ok, "Salsa20 dearmor must still work with 48-byte secrets");
        assert_eq!(
            &packet[28..],
            &original_payload[..],
            "Salsa20 payload must decrypt correctly"
        );
    }

    #[test]
    fn mixed_cipher_suites_fail() {
        let id = test_identity(0x01);
        let planet = make_synthetic_planet();
        let mut node = Node::new(id.clone(), &planet, 1).unwrap();

        let peer_id = test_identity(0x42);
        let shared_secret = [0xEFu8; 48];
        let peer_address = add_active_peer(
            &mut node,
            peer_id,
            "10.0.0.42:9993".parse().unwrap(),
            shared_secret,
        );

        let our_address = *id.address.as_bytes();
        let payload = b"cross-suite test data";
        let mut packet = vec![0u8; 28 + payload.len()];
        packet[0..8].copy_from_slice(&77u64.to_be_bytes());
        packet[8..13].copy_from_slice(&our_address);
        packet[13..18].copy_from_slice(&peer_address);
        packet[18] = CIPHER_SUITE_C25519_POLY1305_SALSA2012 << 3;
        packet[27] = Verb::Frame.to_byte();
        packet[28..].copy_from_slice(payload);

        salsa::armor_packet(&shared_secret, &mut packet, true).unwrap();

        let ok = node.dearmor(
            &mut packet,
            &peer_address,
            CIPHER_SUITE_AES_GMAC_SIV,
            Verb::Frame.to_byte(),
        );
        assert!(
            !ok,
            "dearmoring suite-1-armored packet with suite 3 must fail"
        );
    }

    /// NETWORK_CREDENTIALS carries the sender's COM (upstream
    /// `_doNETWORK_CREDENTIALS` adds it to that peer's membership); it is
    /// stored as the peer's COM, never as ours, and COMs issued to someone
    /// else are ignored.
    #[test]
    fn network_credentials_records_sender_com_without_touching_ours() {
        use crate::controller::engine::{build_signed_com, zt_address_to_u64};

        let network_id = 0xff00000000abcdef_u64;
        let planet = make_synthetic_planet();
        let mut node = Node::new(test_identity(0x01), &planet, 1).unwrap();
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[0x55; 32]);
        let controller_address = controller_address_from_network_id(network_id);
        let our_com = build_signed_com(
            &signing_key,
            &controller_address,
            network_id,
            zt_address_to_u64(node.identity.address.as_bytes()),
            1000,
        );
        let mut net = NetworkMembership::new(network_id, 2800);
        net.our_com = Some(our_com.clone());
        node.networks.push(net);

        let sender_id = test_identity(0x0e);
        let sender = *sender_id.address.as_bytes();
        node.topology.add_peer(sender_id);
        let sender_com = build_signed_com(
            &signing_key,
            &controller_address,
            network_id,
            zt_address_to_u64(&sender),
            1050,
        );
        let other_com = build_signed_com(
            &signing_key,
            &controller_address,
            network_id,
            zt_address_to_u64(&[0x11; 5]),
            1050,
        );
        let payload = NetworkCredentialsPayload {
            coms: vec![other_com, sender_com.clone()],
            sections: NetworkCredentialsPayload::sections_from(0, &[], 0, &[]),
        };
        let mut payload_buf = [0u8; 1024];
        let payload_len = payload.serialize(&mut payload_buf);
        let mut pkt = vec![0u8; 28 + payload_len];
        pkt[0..8].copy_from_slice(&1000u64.to_be_bytes());
        pkt[8..13].copy_from_slice(node.identity.address.as_bytes());
        pkt[13..18].copy_from_slice(&sender);
        pkt[27] = Verb::NetworkCredentials.to_byte();
        pkt[28..].copy_from_slice(&payload_buf[..payload_len]);

        let from: SocketAddr = "192.168.1.1:9993".parse().unwrap();
        node.handle_network_credentials(&pkt, from, 2000);

        let net = node.find_network(network_id).unwrap();
        assert_eq!(net.our_com.as_ref(), Some(&our_com));
        assert_eq!(net.peer_coms.len(), 1);
        assert_eq!(net.peer_coms[0].0, sender);
        assert_eq!(net.peer_coms[0].1, sender_com);
    }

    /// A packet larger than the physical MTU arrives as a head (with
    /// FLAG_FRAGMENTED) plus Fragment packets numbered from 1, in any order,
    /// and is processed once complete.
    #[test]
    fn fragmented_echo_is_reassembled_from_head_and_fragments() {
        use zerotier_protocol::constants::ZT_DEFAULT_PHYSMTU;
        use zerotier_protocol::fragment::fragment_packet;

        let mut rng = XorShift17_11(0x4652);
        let id = Identity::generate(&mut rng).unwrap();
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();
        let our_addr = *node.identity.address.as_bytes();

        let socket: SocketAddr = "203.0.113.9:9993".parse().unwrap();
        let shared_secret = [0x22; 48];
        let peer_addr = add_active_peer(&mut node, test_identity(0x73), socket, shared_secret);

        let echo_payload = vec![0xa5u8; 2_000];
        let packet = crate::vl2::build_encrypted_verb_packet(
            0x0a0b_0c0d_0e0f_1011,
            &peer_addr,
            &our_addr,
            Verb::Echo,
            &echo_payload,
            &shared_secret,
        )
        .unwrap();
        assert!(PacketHeader::from_bytes(&packet).unwrap().is_fragmented());

        let pieces = fragment_packet(&packet, ZT_DEFAULT_PHYSMTU).unwrap();
        assert_eq!(pieces.len(), 2);
        assert!(!is_fragment(&pieces[0]));
        assert!(is_fragment(&pieces[1]));

        // Fragment first, head last.
        let mut piece = pieces[1].clone();
        assert!(node.receive_packet(&mut piece, socket, 5_000).is_empty());
        let mut piece = pieces[0].clone();
        let actions = node.receive_packet(&mut piece, socket, 5_000);
        let replied = actions.iter().any(|action| match action {
            NodeAction::SendTo { data, address } if *address == socket => {
                let mut reply = data.clone();
                salsa::dearmor_packet(&shared_secret, &mut reply).is_ok()
                    && Verb::from_byte(reply[27] & 0x1f) == Some(Verb::Ok)
            }
            _ => false,
        });
        assert!(
            replied,
            "reassembled ECHO must be answered with OK, got {} actions",
            actions.len()
        );
    }

    /// A fragment addressed to another node is forwarded with its hop count
    /// incremented rather than buffered here.
    #[test]
    fn fragments_for_other_destinations_are_relayed() {
        let mut rng = XorShift17_11(0x4653);
        let id = Identity::generate(&mut rng).unwrap();
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();

        let socket: SocketAddr = "203.0.113.10:9993".parse().unwrap();
        let dest = add_active_peer(&mut node, test_identity(0x74), socket, [0x33; 48]);

        let mut fragment = vec![0u8; 40];
        fragment[0..8].copy_from_slice(&7u64.to_be_bytes());
        fragment[8..13].copy_from_slice(&dest);
        fragment[13] = 0xff;
        fragment[14] = (2 << 4) | 1;
        fragment[15] = 0;
        let actions =
            node.receive_packet(&mut fragment, "198.51.100.4:9993".parse().unwrap(), 5_000);
        assert!(matches!(
            &actions[..],
            [NodeAction::SendTo { data, address }] if *address == socket && data[15] == 1
        ));
    }

    /// A non-HELLO packet whose MAC does not verify is dropped whatever its
    /// cipher suite; suite 0 (MAC only) used to fall through to the verb
    /// handlers.
    #[test]
    fn suite0_packet_with_bad_mac_is_not_dispatched() {
        let mut rng = XorShift17_11(0x5055);
        let id = Identity::generate(&mut rng).unwrap();
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();
        let our_addr = *node.identity.address.as_bytes();

        let socket: SocketAddr = "203.0.113.11:9993".parse().unwrap();
        let peer_addr = add_active_peer(&mut node, test_identity(0x75), socket, [0x44; 48]);

        // An ECHO from the peer with cipher suite 0 and a garbage MAC.
        let mut pkt = vec![0u8; 28 + 4];
        pkt[0..8].copy_from_slice(&77u64.to_be_bytes());
        pkt[8..13].copy_from_slice(&our_addr);
        pkt[13..18].copy_from_slice(&peer_addr);
        pkt[18] = 0;
        pkt[19..27].copy_from_slice(&[0xde; 8]);
        pkt[27] = Verb::Echo.to_byte();
        let actions = node.receive_packet(&mut pkt, socket, 5_000);
        assert!(
            actions.is_empty(),
            "unauthenticated ECHO must not be answered, got {} actions",
            actions.len()
        );
    }

    /// A HELLO whose header source differs from the identity it carries is
    /// dropped before any peer or path state is touched.
    #[test]
    fn hello_with_mismatched_header_source_is_dropped() {
        let (client, controller, _shared, hello_bytes) = build_hello_verification_env(46);
        let planet = make_synthetic_planet();
        let mut node = Node::new(controller, &planet, 1).unwrap();
        let client_addr = *client.address.as_bytes();

        let forged_source = [0x0f, 0x1e, 0x2d, 0x3c, 0x4b];
        let mut forged = hello_bytes.clone();
        forged[13..18].copy_from_slice(&forged_source);
        let from: SocketAddr = "192.168.1.120:9993".parse().unwrap();
        let actions = node.receive_packet(&mut forged, from, 2000);
        assert!(actions.is_empty(), "forged HELLO must not be answered");
        assert!(node.topology.get_peer(&client_addr).is_none());
        assert!(node.topology.get_peer(&forged_source).is_none());

        let mut genuine = hello_bytes.clone();
        let actions = node.receive_packet(&mut genuine, from, 3000);
        assert!(!actions.is_empty(), "the genuine HELLO is still accepted");
        assert!(node.topology.get_peer(&client_addr).is_some());
    }

    /// Pushed endpoints are probed at most ZT_PUSH_DIRECT_PATHS_CUTOFF_LIMIT
    /// pushes per window, and never when they point into a joined network's
    /// address space or at a loopback address.
    #[test]
    fn push_direct_paths_is_rate_limited_and_filters_endpoints() {
        use zerotier_protocol::constants::ZT_PUSH_DIRECT_PATHS_CUTOFF_LIMIT;

        let mut rng = XorShift17_11(0x5056);
        let id = Identity::generate(&mut rng).unwrap();
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();
        let our_addr = *node.identity.address.as_bytes();

        let relay_socket: SocketAddr = "203.0.113.12:9993".parse().unwrap();
        let shared_secret = [0x12; 48];
        let peer_addr =
            add_active_peer(&mut node, test_identity(0x76), relay_socket, shared_secret);

        let network_id = 0xff00000000abcdef_u64;
        let mut net = NetworkMembership::new(network_id, 2800);
        net.members.push(NetworkMember {
            zt_address: peer_addr,
            mac: ethernet::derive_mac(&peer_addr, network_id),
            ipv4: Some((Ipv4Addr::new(10, 147, 20, 2), 24)),
            ipv6: None,
            authorized: true,
        });
        node.networks.push(net);

        let push_with = |endpoints: &[&str], packet_id: u64| {
            let payload = zerotier_protocol::verbs::push_direct::PushDirectPathsPayload {
                paths: endpoints
                    .iter()
                    .map(
                        |endpoint| zerotier_protocol::verbs::push_direct::DirectPath {
                            flags: 0,
                            address: InetAddress::from_socket_addr(endpoint.parse().unwrap()),
                        },
                    )
                    .collect(),
            };
            let mut buf = [0u8; 256];
            let len = payload.serialize(&mut buf);
            crate::vl2::build_encrypted_verb_packet(
                packet_id,
                &peer_addr,
                &our_addr,
                Verb::PushDirectPaths,
                &buf[..len],
                &shared_secret,
            )
            .unwrap()
        };
        let hello_targets = |actions: &[NodeAction]| -> Vec<SocketAddr> {
            actions
                .iter()
                .filter_map(|action| match action {
                    NodeAction::SendTo { data, address }
                        if Verb::from_byte(data[27] & 0x1f) == Some(Verb::Hello) =>
                    {
                        Some(*address)
                    }
                    _ => None,
                })
                .collect()
        };

        // Endpoints inside the joined network, loopback and port 0 are never probed.
        let mut packet = push_with(
            &[
                "10.147.20.7:9993",
                "127.0.0.1:9993",
                "198.51.100.5:0",
                "198.51.100.5:9993",
            ],
            1,
        );
        let actions = node.receive_packet(&mut packet, relay_socket, 5_000);
        assert_eq!(
            hello_targets(&actions),
            vec!["198.51.100.5:9993".parse::<SocketAddr>().unwrap()]
        );

        // Pushes beyond the per-window limit are ignored.
        for i in 1..ZT_PUSH_DIRECT_PATHS_CUTOFF_LIMIT as u64 {
            let target = alloc::format!("198.51.100.{}:9993", 10 + i);
            let mut packet = push_with(&[&target], 1 + i);
            let actions = node.receive_packet(&mut packet, relay_socket, 5_000 + i);
            assert_eq!(
                hello_targets(&actions).len(),
                1,
                "push {i} within the limit"
            );
        }
        let mut packet = push_with(&["198.51.100.99:9993"], 100);
        let actions = node.receive_packet(&mut packet, relay_socket, 5_100);
        assert!(
            hello_targets(&actions).is_empty(),
            "push beyond the limit must be ignored"
        );
    }

    /// OK(MULTICAST_GATHER) from an official node is parsed in the upstream
    /// layout and its addresses become subscribers of the gathered group;
    /// a reply for a different group than the one requested is ignored.
    #[test]
    fn multicast_gather_ok_parses_upstream_layout() {
        let id = test_identity(0x01);
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();
        let network_id = 0xfe00000000abcdef_u64;
        let group_mac = [0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb];
        let adi = 0x1234_5678u32;
        node.pending_multicast_gathers.push(PendingMulticastGather {
            packet_id: 42,
            requested_at_ms: 1000,
            network_id,
            mac: group_mac,
            adi,
        });

        let member = [0x2a, 0x2b, 0x2c, 0x2d, 0x2e];
        let mut body = Vec::new();
        body.extend_from_slice(&network_id.to_be_bytes());
        body.extend_from_slice(&group_mac);
        body.extend_from_slice(&adi.to_be_bytes());
        body.extend_from_slice(&5u32.to_be_bytes()); // total known
        body.extend_from_slice(&1u16.to_be_bytes()); // gathered
        body.extend_from_slice(&member);
        node.handle_multicast_gather_ok(42, &body, 2000);
        assert_eq!(
            node.multicast_manager
                .get_subscribers(network_id, &group_mac, adi, 10),
            vec![member]
        );

        node.pending_multicast_gathers.push(PendingMulticastGather {
            packet_id: 43,
            requested_at_ms: 1000,
            network_id,
            mac: group_mac,
            adi: adi + 1,
        });
        node.handle_multicast_gather_ok(43, &body, 2000);
        assert!(node
            .multicast_manager
            .get_subscribers(network_id, &group_mac, adi + 1, 10)
            .is_empty());
    }

    fn error_packet(
        from_peer: &[u8; 5],
        to: &[u8; 5],
        in_re_verb: Verb,
        code: u8,
        network_id: u64,
        secret: &[u8; 48],
    ) -> Vec<u8> {
        let mut body = vec![in_re_verb.to_byte()];
        body.extend_from_slice(&9u64.to_be_bytes());
        body.push(code);
        body.extend_from_slice(&network_id.to_be_bytes());
        crate::vl2::build_encrypted_verb_packet(0x99, from_peer, to, Verb::Error, &body, secret)
            .unwrap()
    }

    /// ERROR(NEED_MEMBERSHIP_CERTIFICATE) makes us push our COM to the
    /// asking peer, at most once per ZT_PEER_CREDENTIALS_REQUEST_RATE_LIMIT.
    #[test]
    fn need_membership_certificate_error_pushes_our_com() {
        use crate::controller::engine::{build_signed_com, zt_address_to_u64};

        let mut rng = XorShift17_11(0x4e43);
        let id = Identity::generate(&mut rng).unwrap();
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();
        let our_addr = *node.identity.address.as_bytes();
        let network_id = 0xfe00000000abcdef_u64;
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[0x55; 32]);
        let mut net = NetworkMembership::new(network_id, 2800);
        net.our_com = Some(build_signed_com(
            &signing_key,
            &controller_address_from_network_id(network_id),
            network_id,
            zt_address_to_u64(&our_addr),
            1000,
        ));
        node.networks.push(net);

        let socket: SocketAddr = "203.0.113.40:9993".parse().unwrap();
        let secret = [0x31; 48];
        let peer = add_active_peer(&mut node, test_identity(0x77), socket, secret);

        let mut packet = error_packet(&peer, &our_addr, Verb::ExtFrame, 0x06, network_id, &secret);
        let actions = node.receive_packet(&mut packet, socket, 5_000);
        let pushed = |actions: &[NodeAction]| {
            actions.iter().any(|action| match action {
                NodeAction::SendTo { data, address } if *address == socket => {
                    let mut reply = data.clone();
                    salsa::dearmor_packet(&secret, &mut reply).is_ok()
                        && Verb::from_byte(reply[27] & 0x1f) == Some(Verb::NetworkCredentials)
                }
                _ => false,
            })
        };
        assert!(pushed(&actions), "credentials must be pushed");

        let mut packet = error_packet(&peer, &our_addr, Verb::ExtFrame, 0x06, network_id, &secret);
        assert!(!pushed(&node.receive_packet(&mut packet, socket, 5_500)));
        let mut packet = error_packet(&peer, &our_addr, Verb::ExtFrame, 0x06, network_id, &secret);
        assert!(pushed(&node.receive_packet(&mut packet, socket, 6_600)));
    }

    /// ACCESS_DENIED / NOT_FOUND from the network's controller set the
    /// network status; the same errors from any other peer are ignored, and
    /// a new config clears them.
    #[test]
    fn controller_errors_set_network_status() {
        let mut rng = XorShift17_11(0x4e44);
        let id = Identity::generate(&mut rng).unwrap();
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();
        let our_addr = *node.identity.address.as_bytes();

        let controller = Identity::generate(&mut rng).unwrap();
        let controller_addr = *controller.address.as_bytes();
        let network_id = (u64::from_be_bytes([
            0,
            0,
            0,
            controller_addr[0],
            controller_addr[1],
            controller_addr[2],
            controller_addr[3],
            controller_addr[4],
        ]) << 24)
            | 0x000001;
        node.join_network(NetworkMembership::new(network_id, 2800));
        let socket: SocketAddr = "203.0.113.41:9993".parse().unwrap();
        let secret = [0x32; 48];
        add_active_peer(&mut node, controller, socket, secret);
        let other_socket: SocketAddr = "203.0.113.42:9993".parse().unwrap();
        let other = add_active_peer(&mut node, test_identity(0x78), other_socket, secret);

        let status = |node: &Node| node.find_network(network_id).unwrap().status_name();
        assert_eq!(status(&node), "REQUESTING_CONFIGURATION");

        let mut packet = error_packet(
            &other,
            &our_addr,
            Verb::NetworkConfigRequest,
            0x07,
            network_id,
            &secret,
        );
        node.receive_packet(&mut packet, other_socket, 5_000);
        assert_eq!(status(&node), "REQUESTING_CONFIGURATION");

        let mut packet = error_packet(
            &controller_addr,
            &our_addr,
            Verb::NetworkConfigRequest,
            0x07,
            network_id,
            &secret,
        );
        node.receive_packet(&mut packet, socket, 5_000);
        assert_eq!(status(&node), "ACCESS_DENIED");

        // NOT_FOUND only counts as a reply to a config request.
        let mut packet = error_packet(
            &controller_addr,
            &our_addr,
            Verb::Echo,
            0x03,
            network_id,
            &secret,
        );
        node.receive_packet(&mut packet, socket, 5_000);
        assert_eq!(status(&node), "ACCESS_DENIED");
        let mut packet = error_packet(
            &controller_addr,
            &our_addr,
            Verb::NetworkConfigRequest,
            0x03,
            network_id,
            &secret,
        );
        node.receive_packet(&mut packet, socket, 5_000);
        assert_eq!(status(&node), "NOT_FOUND");
    }

    fn ok_packet(
        from_peer: &[u8; 5],
        to: &[u8; 5],
        in_re_verb: Verb,
        in_re_packet_id: u64,
        body: &[u8],
        secret: &[u8; 48],
    ) -> Vec<u8> {
        let mut payload = vec![in_re_verb.to_byte()];
        payload.extend_from_slice(&in_re_packet_id.to_be_bytes());
        payload.extend_from_slice(body);
        crate::vl2::build_encrypted_verb_packet(0x77, from_peer, to, Verb::Ok, &payload, secret)
            .unwrap()
    }

    /// An OK(HELLO) that answers nothing we sent must not touch the peer's
    /// session; the same OK answering our HELLO does.
    #[test]
    fn unsolicited_ok_is_ignored() {
        let mut rng = XorShift17_11(0x4f4b);
        let id = Identity::generate(&mut rng).unwrap();
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();
        let our_addr = *node.identity.address.as_bytes();
        let socket: SocketAddr = "203.0.113.50:9993".parse().unwrap();
        let secret = [0x41; 48];
        let peer = add_active_peer(&mut node, test_identity(0x79), socket, secret);

        let mut hello_ok_body = 4_000u64.to_be_bytes().to_vec(); // timestamp echo
        hello_ok_body.extend_from_slice(&[11, 1, 14, 0, 2]); // versions + revision
        let latency = |node: &Node| match node.topology.get_peer(&peer).unwrap().state {
            PeerState::Active { latency_ms, .. } => latency_ms,
            _ => u32::MAX,
        };

        let mut packet = ok_packet(
            &peer,
            &our_addr,
            Verb::Hello,
            0x1234,
            &hello_ok_body,
            &secret,
        );
        node.receive_packet(&mut packet, socket, 5_000);
        assert_eq!(
            latency(&node),
            10,
            "unsolicited OK(HELLO) changed the session"
        );

        let request = node.allocate_request_id();
        let mut packet = ok_packet(
            &peer,
            &our_addr,
            Verb::Hello,
            request,
            &hello_ok_body,
            &secret,
        );
        node.receive_packet(&mut packet, socket, 5_000);
        assert_eq!(latency(&node), 1_000);
    }

    /// OK(WHOIS) is only trusted from a root (upstream requires the peer to
    /// be upstream), even when it answers a request we sent.
    #[test]
    fn whois_answers_from_non_roots_are_ignored() {
        let mut rng = XorShift17_11(0x5748);
        let id = Identity::generate(&mut rng).unwrap();
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();
        let our_addr = *node.identity.address.as_bytes();
        let socket: SocketAddr = "203.0.113.51:9993".parse().unwrap();
        let secret = [0x42; 48];
        let peer = add_active_peer(&mut node, test_identity(0x7a), socket, secret);

        let learned = Identity::generate(&mut rng).unwrap();
        let learned_addr = *learned.address.as_bytes();
        let mut body = [0u8; 128];
        let n = zerotier_protocol::identity_wire::serialize_identity_public(&learned, &mut body);
        let request = node.allocate_request_id();
        let mut packet = ok_packet(&peer, &our_addr, Verb::Whois, request, &body[..n], &secret);
        node.receive_packet(&mut packet, socket, 5_000);
        assert!(node.topology.get_peer(&learned_addr).is_none());
    }

    /// RENDEZVOUS from a peer that is not a root is ignored.
    #[test]
    fn rendezvous_from_non_root_is_ignored() {
        let mut rng = XorShift17_11(0x5256);
        let id = Identity::generate(&mut rng).unwrap();
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();
        let our_addr = *node.identity.address.as_bytes();
        let socket: SocketAddr = "203.0.113.52:9993".parse().unwrap();
        let secret = [0x43; 48];
        let peer = add_active_peer(&mut node, test_identity(0x7b), socket, secret);
        let other = test_identity(0x7c);
        let other_addr = *other.address.as_bytes();
        node.topology.add_peer(other);

        let rendezvous = RendezvousPayload {
            flags: 0,
            peer_address: other_addr,
            address: InetAddress::V4 {
                ip: [198, 51, 100, 77],
                port: 9993,
            },
        };
        let mut body = [0u8; 64];
        let n = rendezvous.serialize(&mut body);
        let mut packet = crate::vl2::build_encrypted_verb_packet(
            0x55,
            &peer,
            &our_addr,
            Verb::Rendezvous,
            &body[..n],
            &secret,
        )
        .unwrap();
        let actions = node.receive_packet(&mut packet, socket, 5_000);
        assert!(
            actions.is_empty(),
            "non-root RENDEZVOUS must not trigger a HELLO"
        );
    }

    /// ECHO is answered at most once per ZT_PEER_GENERAL_RATE_LIMIT / 6 per
    /// path.
    #[test]
    fn echo_is_rate_limited_per_path() {
        let mut rng = XorShift17_11(0x4543);
        let id = Identity::generate(&mut rng).unwrap();
        let planet = make_synthetic_planet();
        let mut node = Node::new(id, &planet, 1).unwrap();
        let our_addr = *node.identity.address.as_bytes();
        let socket: SocketAddr = "203.0.113.53:9993".parse().unwrap();
        let secret = [0x44; 48];
        let peer = add_active_peer(&mut node, test_identity(0x7d), socket, secret);

        let mut answered_at = |now_ms: u64| {
            let mut packet = crate::vl2::build_encrypted_verb_packet(
                now_ms,
                &peer,
                &our_addr,
                Verb::Echo,
                &[1, 2, 3, 4],
                &secret,
            )
            .unwrap();
            !node.receive_packet(&mut packet, socket, now_ms).is_empty()
        };
        assert!(answered_at(5_000));
        assert!(!answered_at(5_100));
        assert!(answered_at(5_200));
    }

    /// We announce the groups an upstream member with our addresses would:
    /// the broadcast MAC with each IPv4 address as ADI (ARP), the
    /// solicited-node group of each IPv6 address (NDP), and broadcast. They
    /// are ours, so they never expire with peers' subscriptions.
    #[test]
    fn announced_groups_follow_our_addresses_and_do_not_expire() {
        let planet = make_synthetic_planet();
        let mut node = Node::new(test_identity(0x01), &planet, 1).unwrap();
        let our_address = *node.identity.address.as_bytes();
        let peer_socket: SocketAddr = "10.0.0.2:9993".parse().unwrap();
        let secret = [0x34; 48];
        let peer = add_active_peer(&mut node, test_identity(0x02), peer_socket, secret);

        let network_id = 0xfe00000000abcdef;
        let mut membership = make_membership_with_peer(network_id, our_address, peer);
        let our_v6: Ipv6Addr = "fd00::1:2:3".parse().unwrap();
        membership.members.retain(|m| m.zt_address != our_address);
        membership.members.push(NetworkMember {
            zt_address: our_address,
            mac: ethernet::derive_mac(&our_address, network_id),
            ipv4: Some((Ipv4Addr::new(10, 147, 20, 5), 24)),
            ipv6: Some((our_v6, 64)),
            authorized: true,
        });
        node.join_network(membership);

        let groups = &node.find_network(network_id).unwrap().multicast_groups;
        let has = |mac: [u8; 6], adi: u32| groups.iter().any(|g| g.mac == mac && g.adi == adi);
        assert!(has([0xff; 6], u32::from(Ipv4Addr::new(10, 147, 20, 5))));
        assert!(has([0x33, 0x33, 0xff, 0x02, 0x00, 0x03], 0));
        assert!(has([0xff; 6], 0));

        // Past the 90 s subscription expiry, the LIKE still carries them.
        let actions = node.tick(100_000);
        let liked = actions.iter().any(|action| match action {
            NodeAction::SendTo { data, address } if *address == peer_socket => {
                let mut packet = data.clone();
                salsa::dearmor_packet(&secret, &mut packet).is_ok()
                    && Verb::from_byte(packet[27] & 0x1f) == Some(Verb::MulticastLike)
                    && packet[28..].len() == 18 * 3
            }
            _ => false,
        });
        assert!(liked, "MULTICAST_LIKE with our three groups expected");
    }

    /// Peers silent for ZT_PEER_ACTIVITY_TIMEOUT are forgotten, including a
    /// WHOIS-learned peer that never answered; roots and the controllers of
    /// joined networks are kept.
    #[test]
    fn silent_peers_are_forgotten_but_roots_and_controllers_stay() {
        let planet = make_synthetic_planet();
        let mut node = Node::new(test_identity(0x01), &planet, 1).unwrap();
        let root = node.topology.roots[0];

        let controller = test_identity(0x60);
        let controller_addr = *controller.address.as_bytes();
        let network_id = u64::from_be_bytes([
            0,
            0,
            0,
            controller_addr[0],
            controller_addr[1],
            controller_addr[2],
            controller_addr[3],
            controller_addr[4],
        ]) << 24
            | 1;
        node.join_network(NetworkMembership::new(network_id, 2800));
        add_active_peer(
            &mut node,
            controller,
            "10.0.0.60:9993".parse().unwrap(),
            [1; 48],
        );
        let talker = add_active_peer(
            &mut node,
            test_identity(0x61),
            "10.0.0.61:9993".parse().unwrap(),
            [2; 48],
        );
        let learned = test_identity(0x62);
        let learned_addr = *learned.address.as_bytes();
        node.topology.add_peer(learned);

        node.tick(1_000);
        assert!(node.topology.get_peer(&learned_addr).is_some());

        node.tick(1_000 + ZT_PEER_ACTIVITY_TIMEOUT);
        assert!(node.topology.get_peer(&learned_addr).is_none());
        assert!(node.topology.get_peer(&talker).is_none());
        assert!(node.topology.get_peer(&root).is_some());
        assert!(node.topology.get_peer(&controller_addr).is_some());
    }

    /// The address a peer saw our HELLO come from (OK(HELLO), direct only)
    /// is advertised in PUSH_DIRECT_PATHS; a report in a different scope
    /// than the reporter's own address is not believed.
    #[test]
    fn external_address_from_ok_hello_is_advertised() {
        let planet = make_synthetic_planet();
        let mut node = Node::new(test_identity(0x01), &planet, 1).unwrap();
        let our_address = *node.identity.address.as_bytes();
        let peer_id = test_identity(0x63);
        let peer = *peer_id.address.as_bytes();
        let peer_socket: SocketAddr = "198.51.100.10:9993".parse().unwrap();
        let secret = [0x35; 48];
        add_active_peer(&mut node, peer_id, peer_socket, secret);
        node.join_network(make_membership_with_peer(
            0xfe00000000abcdef,
            our_address,
            peer,
        ));

        let ok_hello = |node: &mut Node, external: &str| {
            let request = node.allocate_request_id();
            let mut buf = [0u8; 256];
            let len = RootManager::build_ok_hello(
                &test_identity(0x63),
                &our_address,
                request,
                900,
                &secret,
                0x55,
                false,
                Some(external.parse().unwrap()),
                &[],
                &mut buf,
            )
            .unwrap();
            let mut packet = buf[..len].to_vec();
            node.receive_packet(&mut packet, peer_socket, 1_000);
        };

        ok_hello(&mut node, "10.9.8.7:9993");
        assert!(node.advertised_endpoints(1_000).is_empty());

        ok_hello(&mut node, "203.0.113.77:41000");
        let public: SocketAddr = "203.0.113.77:41000".parse().unwrap();
        assert_eq!(node.advertised_endpoints(1_000), vec![public]);
        assert!(node
            .advertised_endpoints(1_000 + ZT_SELFAWARENESS_ENTRY_TIMEOUT)
            .is_empty());

        let pushed = node.tick(2_000).iter().any(|action| match action {
            NodeAction::SendTo { data, address } if *address == peer_socket => {
                let mut packet = data.clone();
                salsa::dearmor_packet(&secret, &mut packet).is_ok()
                    && Verb::from_byte(packet[27] & 0x1f) == Some(Verb::PushDirectPaths)
                    && zerotier_protocol::verbs::push_direct::PushDirectPathsPayload::deserialize(
                        &packet[28..],
                    )
                    .is_ok_and(|push| {
                        push.paths
                            .iter()
                            .any(|path| path.address.to_socket_addr() == Some(public))
                    })
            }
            _ => false,
        });
        assert!(
            pushed,
            "the external address must be pushed to network peers"
        );
    }

    /// A full HELLO / OK(HELLO) exchange between two nodes establishes the
    /// session on the side that sent the HELLO: the reply must name the
    /// HELLO's packet ID, or the expected-reply gate drops it.
    #[test]
    fn hello_handshake_between_two_nodes_establishes_a_session() {
        let mut rng = XorShift17_11(0x4853);
        let planet = make_synthetic_planet();
        let mut a = Node::new(Identity::generate(&mut rng).unwrap(), &planet, 1).unwrap();
        let mut b = Node::new(Identity::generate(&mut rng).unwrap(), &planet, 100).unwrap();
        let a_socket: SocketAddr = "198.51.100.1:9993".parse().unwrap();
        let b_socket: SocketAddr = "198.51.100.2:9993".parse().unwrap();
        let b_address = *b.identity.address.as_bytes();
        a.topology.add_peer(Identity {
            address: b.identity.address,
            public_key: b.identity.public_key.clone(),
            secret: None,
        });

        a.send_probe_hello(&b_address, b_socket, 1_000, "test");
        let hellos = a.drain_actions();
        let NodeAction::SendTo { data, .. } = &hellos[0] else {
            panic!("expected a HELLO, got {hellos:?}");
        };
        let mut hello = data.clone();
        let replies = b.receive_packet(&mut hello, a_socket, 1_010);
        let NodeAction::SendTo { data, address } = &replies[0] else {
            panic!("expected OK(HELLO), got {replies:?}");
        };
        assert_eq!(*address, a_socket);
        let mut ok = data.clone();
        a.receive_packet(&mut ok, b_socket, 1_020);

        let peer = a.topology.get_peer(&b_address).unwrap();
        assert!(
            matches!(peer.state, PeerState::Active { latency_ms: 20, .. }),
            "session must be established from the OK(HELLO), got {:?}",
            peer.state
        );
    }

    /// A root holding a newer version of a moon a client orbits sends it in
    /// its OK(HELLO); the client checks the signature against the old
    /// version's key, switches to it and reports it for storage.
    #[test]
    fn root_pushes_a_newer_moon_in_ok_hello() {
        use zerotier_protocol::world::WorldRoot;

        let mut rng = XorShift17_11(0x574f);
        let planet = make_synthetic_planet();
        let root_identity = Identity::generate(&mut rng).unwrap();
        let root_address = *root_identity.address.as_bytes();
        let root_socket: SocketAddr = "203.0.113.70:9993".parse().unwrap();
        let client_socket: SocketAddr = "198.51.100.71:9993".parse().unwrap();
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[0x24; 32]);
        let mut public_key = [0u8; 64];
        public_key[32..].copy_from_slice(signing_key.verifying_key().as_bytes());
        let moon = |timestamp: u64| {
            let bytes = crate::controller::world_gen::generate_moon(
                0x0000_00aa_bbcc_ddee,
                timestamp,
                vec![WorldRoot {
                    identity: Identity {
                        address: root_identity.address,
                        public_key: root_identity.public_key.clone(),
                        secret: None,
                    },
                    endpoints: vec![InetAddress::from_socket_addr(root_socket)],
                }],
                &signing_key,
                &public_key,
            );
            World::deserialize(&bytes).unwrap()
        };

        let mut client = Node::new(Identity::generate(&mut rng).unwrap(), &planet, 1).unwrap();
        client.topology.load_moon(moon(1_000)).unwrap();
        let mut root = Node::new(root_identity.clone(), &planet, 50).unwrap();
        root.topology.load_moon(moon(2_000)).unwrap();

        client.send_probe_hello(&root_address, root_socket, 5_000, "test");
        let hello = client.drain_actions();
        let NodeAction::SendTo { data, .. } = &hello[0] else {
            panic!("expected HELLO");
        };
        let replies = root.receive_packet(&mut data.clone(), client_socket, 5_010);
        let NodeAction::SendTo { data, .. } = &replies[0] else {
            panic!("expected OK(HELLO), got {replies:?}");
        };
        let actions = client.receive_packet(&mut data.clone(), root_socket, 5_020);

        assert_eq!(client.topology.moons[0].timestamp, 2_000);
        assert!(actions.iter().any(|action| matches!(
            action,
            NodeAction::WorldUpdated { world_id: 0x0000_00aa_bbcc_ddee, is_moon: true, data }
                if World::deserialize(data).is_ok_and(|w| w.timestamp == 2_000)
        )));
    }

    fn config_payload(network_id: u64, dict: &Dictionary) -> NetworkConfigPayload {
        NetworkConfigPayload {
            network_id,
            dict_data: dict.serialize(),
            flags: None,
            config_update_id: None,
            total_length: None,
            chunk_index: None,
            signature_type: None,
            signature: None,
        }
    }

    /// Rules come from version 6 configs on; older ones carry none and
    /// filter nothing, and rules that do not parse leave the last good
    /// ones in force.
    #[test]
    fn network_config_rules_take_effect() {
        use crate::controller::rules::{serialize_rules, Rule, ACTION_ACCEPT, MATCH_ETHERTYPE};

        let planet = make_synthetic_planet();
        let mut node = Node::new(test_identity(0x01), &planet, 1).unwrap();
        let network_id = 0xfe00000000abcdef_u64;
        node.join_network(NetworkMembership::new(network_id, 2800));
        let accept = Rule {
            rule_type: ACTION_ACCEPT,
            not_flag: false,
            or_flag: false,
            value: vec![],
        };
        let apply = |node: &mut Node, version: u64, rules: Vec<u8>| {
            let mut dict = Dictionary::new();
            dict.add_hex("v", version);
            dict.add_binary("R", rules);
            node.apply_received_network_config(config_payload(network_id, &dict));
            let net = node.find_network(network_id).unwrap();
            net.rules.as_ref().map(|config| config.rules.clone())
        };

        let accept_all = serialize_rules(core::slice::from_ref(&accept));
        assert_eq!(
            apply(&mut node, 7, accept_all.clone()),
            Some(vec![accept.clone()])
        );
        let truncated = vec![MATCH_ETHERTYPE, 2, 0x08];
        assert_eq!(apply(&mut node, 7, truncated), Some(vec![accept]));
        assert_eq!(apply(&mut node, 5, accept_all), None);
    }

    fn network_credentials_packet(from: &[u8; 5], to: &[u8; 5], sections: Vec<u8>) -> Vec<u8> {
        let payload = NetworkCredentialsPayload {
            coms: vec![],
            sections,
        };
        let mut buf = vec![0u8; 16 + payload.sections.len()];
        let len = payload.serialize(&mut buf);
        let mut packet = vec![0u8; 28];
        packet[8..13].copy_from_slice(to);
        packet[13..18].copy_from_slice(from);
        packet[27] = Verb::NetworkCredentials.to_byte();
        packet.extend_from_slice(&buf[..len]);
        packet
    }

    /// Tags and capabilities a member pushes are filed under the member
    /// they were issued to, once the controller's signature checks out and
    /// only on a network whose config has rules.
    #[test]
    fn network_credentials_file_member_tags_and_capabilities() {
        use crate::controller::rules::{
            serialize_capabilities_signed, serialize_tags_signed, Capability, Tag,
        };

        let planet = make_synthetic_planet();
        let mut node = Node::new(test_identity(0x01), &planet, 1).unwrap();
        let our_address = *node.identity.address.as_bytes();
        let network_id = 0xfe00000000abcdef_u64;
        node.join_network(NetworkMembership::new(network_id, 2800));
        certify(&mut node, network_id, &[]);
        let sender_id = test_identity(0x0e);
        let sender = *sender_id.address.as_bytes();
        node.topology.add_peer(sender_id);

        let controller = controller_address_from_network_id(network_id);
        let key = ed25519_dalek::SigningKey::from_bytes(&[0x55; 32]);
        let forger = ed25519_dalek::SigningKey::from_bytes(&[0x66; 32]);
        let tag = |id, key| {
            let tag = Tag { id, value: id + 1 };
            serialize_tags_signed(&[tag], network_id, &sender, &controller, 1000, key)
        };
        let tags = [tag(1, &key), tag(3, &forger)].concat();
        let capability = Capability {
            id: 9,
            rules: vec![],
        };
        let caps = serialize_capabilities_signed(
            &[capability],
            network_id,
            &sender,
            &controller,
            1000,
            &key,
        );
        let sections = NetworkCredentialsPayload::sections_from(1, &caps, 2, &tags);
        let from: SocketAddr = "192.168.1.1:9993".parse().unwrap();

        let packet = network_credentials_packet(&sender, &our_address, sections.clone());
        node.handle_network_credentials(&packet, from, 2000);
        assert!(node
            .find_network(network_id)
            .unwrap()
            .peer_credentials
            .is_empty());

        node.find_network_mut(network_id).unwrap().rules = Some(crate::filter::NetworkRules {
            network_id,
            ..Default::default()
        });
        node.handle_network_credentials(&packet, from, 4000);
        let held = &node.find_network(network_id).unwrap().peer_credentials[&sender];
        let tag_ids: Vec<u32> = held.tags.iter().map(|tag| tag.tag.id).collect();
        let cap_ids: Vec<u32> = held
            .capabilities
            .iter()
            .map(|cap| cap.capability.id)
            .collect();
        assert_eq!((tag_ids, cap_ids), (vec![1], vec![9]));
    }

    /// Our capabilities and tags from the config go out with our COM, as a
    /// member reads them back.
    #[test]
    fn credentials_push_carries_our_capabilities_and_tags() {
        use crate::controller::rules::{
            deserialize_capabilities, deserialize_credential_sections, deserialize_tags,
            serialize_capabilities_signed, serialize_tags_signed, Capability, Tag,
        };

        let planet = make_synthetic_planet();
        let mut node = Node::new(test_identity(0x01), &planet, 1).unwrap();
        let our_address = *node.identity.address.as_bytes();
        let network_id = 0xfe00000000abcdef_u64;
        node.join_network(NetworkMembership::new(network_id, 2800));
        certify(&mut node, network_id, &[]);
        let socket: SocketAddr = "203.0.113.43:9993".parse().unwrap();
        let secret = [0x33; 48];
        let peer = add_active_peer(&mut node, test_identity(0x79), socket, secret);

        let controller = controller_address_from_network_id(network_id);
        let key = ed25519_dalek::SigningKey::from_bytes(&[0x55; 32]);
        let capability = Capability {
            id: 4,
            rules: vec![],
        };
        let capabilities = deserialize_capabilities(&serialize_capabilities_signed(
            &[capability],
            network_id,
            &our_address,
            &controller,
            1000,
            &key,
        ));
        let tags = deserialize_tags(&serialize_tags_signed(
            &[Tag { id: 1, value: 2 }, Tag { id: 5, value: 6 }],
            network_id,
            &our_address,
            &controller,
            1000,
            &key,
        ));
        node.find_network_mut(network_id).unwrap().rules = Some(crate::filter::NetworkRules {
            network_id,
            capabilities: capabilities.clone(),
            tags: tags.clone(),
            ..Default::default()
        });

        let actions = node.credentials_if_needed(network_id, &peer, 2000);
        let [NodeAction::SendTo { data, address }] = actions.as_slice() else {
            panic!("one packet expected, got {actions:?}");
        };
        assert_eq!(*address, socket);
        let mut packet = data.clone();
        salsa::dearmor_packet(&secret, &mut packet).unwrap();
        let payload = NetworkCredentialsPayload::deserialize(&packet[28..]).unwrap();
        assert_eq!(payload.coms.len(), 1);
        assert_eq!(
            deserialize_credential_sections(&payload.sections).unwrap(),
            (capabilities, tags)
        );
    }

    /// Capabilities too many for one packet spread over several, tags
    /// after them, none lost or repeated.
    #[test]
    fn credential_sections_spread_over_packets() {
        use crate::controller::rules::{
            deserialize_capabilities, deserialize_credential_sections, deserialize_tags,
            serialize_capabilities_signed, serialize_tags_signed, Capability, Rule, Tag,
            MATCH_MAC_SOURCE, MAX_CAPABILITY_RULES,
        };

        let key = ed25519_dalek::SigningKey::from_bytes(&[0x55; 32]);
        let network_id = 0xfe00000000abcdef_u64;
        let controller = controller_address_from_network_id(network_id);
        let member = [0x0a; 5];
        let mac_rule = Rule {
            rule_type: MATCH_MAC_SOURCE,
            not_flag: false,
            or_flag: false,
            value: vec![2; 6],
        };
        let caps: Vec<Capability> = (0..30)
            .map(|id| Capability {
                id,
                rules: vec![mac_rule.clone(); MAX_CAPABILITY_RULES],
            })
            .collect();
        let capabilities = deserialize_capabilities(&serialize_capabilities_signed(
            &caps,
            network_id,
            &member,
            &controller,
            1000,
            &key,
        ));
        let tags = deserialize_tags(&serialize_tags_signed(
            &[Tag { id: 1, value: 2 }],
            network_id,
            &member,
            &controller,
            1000,
            &key,
        ));
        assert_eq!(capabilities.len(), 30);

        let sections = credential_sections(&capabilities, &tags);
        assert!(sections.len() > 1, "{} sections", sections.len());
        let (mut all_caps, mut all_tags) = (Vec::new(), Vec::new());
        for section in &sections {
            assert!(section.len() < ZT_MAX_PACKET_FRAGMENTS * ZT_DEFAULT_PHYSMTU - 1024);
            let (caps, tags) = deserialize_credential_sections(section).unwrap();
            all_caps.extend(caps);
            all_tags.extend(tags);
        }
        assert_eq!((all_caps, all_tags), (capabilities, tags));
        assert_eq!(credential_sections(&[], &[]).len(), 1);
    }
}
