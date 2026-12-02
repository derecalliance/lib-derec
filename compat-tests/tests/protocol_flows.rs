// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! Whole protocol flows between this build and the releases a peer may still
//! run.
//!
//! Each side is a complete `DeRecProtocol` of its own version over in-memory
//! stores; only envelopes cross between them, routed by endpoint URI. A
//! release advertises no capabilities at pairing, so this build must treat it
//! as protocol 0.0 with key rotation unsupported: it pairs, shares, unpairs
//! and discovers as before, never advances a key the release cannot follow,
//! and refuses locally what the release cannot express.

#[path = "../../library/tests/support/protocol_doubles.rs"]
mod protocol_doubles;

use std::collections::{HashMap, VecDeque};

use derec_library::Error;
use derec_library::primitives::pairing::PairingError;
use derec_library::protocol::types::{
    HelperInfo, ReplicaInfo, ReplicaRole, Replicas, Secret, SecretValue, UserSecret,
};
use derec_library::protocol::{
    DeRecFlow, KeyRotation, ProcessError, SecretKind, decode_secret, encode_secret,
};
use derec_library::types::ChannelId;
use derec_proto::{Protocol, StatusEnum, TransportProtocol};
use prost::Message as _;
use tokio::runtime::{Builder, Runtime};

const SECRET_ID: u64 = 0x00C0_4A7F;

const OWNER: &str = "https://owner.example/derec";
const HELPER_A: &str = "https://helper-a.example/derec";
const HELPER_B: &str = "https://helper-b.example/derec";
const SOURCE: &str = "https://source.example/derec";
const FIRST: &str = "https://first.example/derec";
const JOINER: &str = "https://joiner.example/derec";

const SOURCE_ID: u64 = 0x5005;
const FIRST_ID: u64 = 0xD001;
const JOINER_ID: u64 = 0xD002;

/// The four capability keys and what a peer that advertises none reads as.
const DEFAULT_CAPABILITIES: [(&str, &str); 4] = [
    ("derec.min_protocol_version", "0.0"),
    ("derec.protocol_version", "0.0"),
    ("derec.deprecated_below", "0.0"),
    ("derec.key_rotation", "unsupported"),
];

/// The role a device takes when it starts pairing from a contact.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Owner,
    Helper,
    ReplicaDestination,
}

/// This build's key-rotation setting; a release has none and stays `Off`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Rotation {
    #[default]
    Off,
    Preferred,
    Required,
}

#[derive(Clone, Copy, Debug, Default)]
struct Settings {
    replica_id: Option<u64>,
    rotation: Rotation,
}

impl Settings {
    fn rotating(rotation: Rotation) -> Self {
        Self {
            rotation,
            ..Self::default()
        }
    }

    fn replica(replica_id: u64) -> Self {
        Self {
            replica_id: Some(replica_id),
            ..Self::default()
        }
    }
}

/// An event, read the same way whichever version reported it.
#[derive(Clone, Debug)]
enum Ev {
    PairingCompleted {
        channel_id: u64,
        pairing_channel_id: u64,
    },
    PairingRefused {
        status: i32,
        error_code: String,
    },
    Unpaired {
        channel_id: u64,
    },
    /// Each listed version as `(secret_id, version, channel)`; the channel
    /// is `None` from a release, whose entries have no such field.
    SecretsDiscovered {
        entries: Vec<(u64, u32, Option<u64>)>,
    },
    ReplicaRemoved {
        replica_id: u64,
    },
    ReplicaSourceChanged {
        replica_id: u64,
    },
    SelfRemovedFromGroup,
    /// A `process` or `accept` call that returned an error.
    Error(String),
    /// Any other event, as its `Debug` rendering.
    Other(String),
}

/// Events that report a refusal, a failure or an unread message.
const TROUBLE: &[&str] = &[
    "RequestFailed",
    "ErrorResponseReceived",
    "ShareRefused",
    "ShareRejected",
    "ShareVerifyRejected",
    "ReplicaSecretRefused",
    "ReplicaVersionConflict",
    "ReplicaSyncRejected",
    "ReplicaSyncFailed",
    "UnpairRejected",
    "UnpairFailed",
    "PrePairRejected",
    "ChannelInfoUpdateRejected",
    "MessageIgnored",
    "DiscoveryFailed",
    "ProtectSecretFailed",
];

impl Ev {
    fn is_trouble(&self) -> bool {
        match self {
            Ev::Error(_) | Ev::PairingRefused { .. } => true,
            Ev::Other(debug) => {
                let name = debug
                    .split(|c: char| !c.is_alphanumeric())
                    .next()
                    .unwrap_or_default();
                TROUBLE.contains(&name)
            }
            _ => false,
        }
    }
}

/// A stored helper channel.
#[derive(Clone, Debug)]
struct Chan {
    channel_id: u64,
    info: HashMap<String, String>,
    status: String,
}

/// A stored replica-group member.
#[derive(Clone, Debug)]
struct Member {
    replica_id: u64,
    channel_id: u64,
    role: String,
}

/// One device, whichever version it runs.
trait Node {
    fn label(&self) -> &'static str;
    fn uri(&self) -> &'static str;
    fn create_contact(&mut self, channel: u64) -> Vec<u8>;
    fn scan(&mut self, kind: Kind, contact: &[u8]) -> Result<Vec<Ev>, String>;
    /// Process one envelope and accept every action it asks for.
    fn process(&mut self, bytes: &[u8]) -> Vec<Ev>;
    /// Take everything sent so far as `(destination uri, envelope)`.
    fn drain(&mut self) -> Vec<(String, Vec<u8>)>;
    fn fingerprint(&mut self, channel: u64) -> String;
    fn confirm(&mut self, channel: u64, fingerprint: &str);
    fn publish(&mut self, payload: &[u8]) -> Result<Vec<Ev>, String>;
    fn discover(&mut self) -> Result<Vec<Ev>, String>;
    fn unpair(&mut self, channel: u64) -> Result<Vec<Ev>, String>;
    fn unpair_replica(&mut self, replica_id: u64) -> Result<Vec<Ev>, String>;
    fn helpers(&self) -> Vec<Chan>;
    fn members(&self) -> Vec<Member>;
    /// The payloads and version of the latest snapshot this device holds.
    fn snapshot(&self) -> Option<(u32, Vec<Vec<u8>>)>;
    /// The share versions this device holds on `channel`.
    fn stored_versions(&self, channel: u64) -> Vec<u32>;
    /// The key epoch of `channel`; a release has none and is always at 0.
    fn epoch(&self, channel: u64) -> u32;
}

/// A device as the exchange helpers take it.
type Device = dyn Node + 'static;

trait Spawn: Node + Sized + 'static {
    fn spawn(label: &'static str, uri: &'static str, settings: Settings) -> Self;
}

/// A `Node` impl for one version's `DeRecProtocol`, written once.
///
/// `$kind` is `current` or `release`: the two differ only in the key-rotation
/// setting, the linked-unpair field and the channel a discovery entry names.
macro_rules! node_impl {
    (@rotation current, $builder:expr, $rotation:expr) => {
        $builder.with_key_rotation(match $rotation {
            Rotation::Off => KeyRotation::Off,
            Rotation::Preferred => KeyRotation::Preferred,
            Rotation::Required => KeyRotation::Required,
        })
    };
    (@rotation release, $builder:expr, $rotation:expr) => {{
        assert_eq!($rotation, Rotation::Off, "a release has no key rotation");
        $builder
    }};
    (@unpair current, $lib:ident, $channel:expr) => {
        $lib::protocol::DeRecFlow::Unpair {
            channel_id: $lib::types::ChannelId($channel),
            memo: Some("bye".to_owned()),
            linked_channel_id: None,
        }
    };
    (@unpair release, $lib:ident, $channel:expr) => {
        $lib::protocol::DeRecFlow::Unpair {
            channel_id: $lib::types::ChannelId($channel),
            memo: Some("bye".to_owned()),
        }
    };
    (@entry_channel current, $entry:expr) => {
        Some($entry.channel_id.0)
    };
    (@entry_channel release, $entry:expr) => {{
        let _ = &$entry;
        None
    }};
    (@epoch current, $node:expr, $channel:expr) => {{
        let data = $node.secrets.data.lock().unwrap();
        match data.get(&(SECRET_ID, $channel, SecretKind::KeyRing as u8)) {
            Some(SecretValue::KeyRing(ring)) => ring.epoch(),
            _ => 0,
        }
    }};
    (@epoch release, $node:expr, $channel:expr) => {{
        let _ = (&$node.secrets, $channel);
        0
    }};
    ($kind:tt, $name:ident, $lib:ident, $proto:ident, $doubles:ident) => {
        pub struct $name {
            label: &'static str,
            uri: &'static str,
            protocol: $lib::protocol::DeRecProtocol<
                $doubles::InMemChannelStore,
                $doubles::InMemShareStore,
                $doubles::InMemSecretStore,
                $doubles::InMemUserSecretStore,
                $doubles::InMemPersistedStateStore,
                $doubles::RecordingTransport,
            >,
            channels: $doubles::InMemChannelStore,
            shares: $doubles::InMemShareStore,
            secrets: $doubles::InMemSecretStore,
            user_secrets: $doubles::InMemUserSecretStore,
            transport: $doubles::RecordingTransport,
            runtime: Runtime,
        }

        impl $name {
            fn normalize(event: &$lib::protocol::DeRecEvent) -> Ev {
                use $lib::protocol::DeRecEvent as E;
                match event {
                    E::PairingCompleted {
                        channel_id,
                        pairing_channel_id,
                        ..
                    } => Ev::PairingCompleted {
                        channel_id: channel_id.0,
                        pairing_channel_id: pairing_channel_id.0,
                    },
                    E::PairingRefused {
                        status, error_code, ..
                    } => Ev::PairingRefused {
                        status: *status,
                        error_code: error_code.clone(),
                    },
                    E::Unpaired { channel_id, .. } => Ev::Unpaired {
                        channel_id: channel_id.0,
                    },
                    E::SecretsDiscovered { secrets, .. } => Ev::SecretsDiscovered {
                        entries: secrets
                            .iter()
                            .flat_map(|secret| {
                                secret.versions.iter().map(move |entry| {
                                    (
                                        secret.secret_id,
                                        entry.version,
                                        node_impl!(@entry_channel $kind, entry),
                                    )
                                })
                            })
                            .collect(),
                    },
                    E::ReplicaRemoved { replica_id } => Ev::ReplicaRemoved {
                        replica_id: *replica_id,
                    },
                    E::ReplicaSourceChanged { replica_id } => Ev::ReplicaSourceChanged {
                        replica_id: *replica_id,
                    },
                    E::SelfRemovedFromGroup { .. } => Ev::SelfRemovedFromGroup,
                    other => Ev::Other(format!("{other:?}")),
                }
            }

            fn events(
                events: &[$lib::protocol::DeRecEvent],
            ) -> Vec<Ev> {
                events.iter().map(Self::normalize).collect()
            }

            fn start(&mut self, flow: $lib::protocol::DeRecFlow) -> Result<Vec<Ev>, String> {
                self.runtime
                    .block_on(self.protocol.start(flow))
                    .map(|events| Self::events(&events))
                    .map_err(|e| format!("{e:?}"))
            }
        }

        impl Spawn for $name {
            fn spawn(label: &'static str, uri: &'static str, settings: Settings) -> Self {
                let channels = $doubles::InMemChannelStore::default();
                let shares = $doubles::InMemShareStore::default();
                let secrets = $doubles::InMemSecretStore::default();
                let user_secrets = $doubles::InMemUserSecretStore::default();
                let transport = $doubles::RecordingTransport::default();
                let builder = $lib::protocol::DeRecProtocolBuilder::new(SECRET_ID)
                    .with_channel_store(channels.clone())
                    .with_share_store(shares.clone())
                    .with_secret_store(secrets.clone())
                    .with_user_secret_store(user_secrets.clone())
                    .with_transport(transport.clone())
                    .with_state_store($doubles::InMemPersistedStateStore::default())
                    .with_own_transports([uri])
                    .with_threshold(2)
                    .with_communication_info(HashMap::from([(
                        "name".to_owned(),
                        label.to_owned(),
                    )]));
                let builder = node_impl!(@rotation $kind, builder, settings.rotation);
                let builder = match settings.replica_id {
                    Some(id) => builder.with_replica_id(id),
                    None => builder,
                };
                Self {
                    label,
                    uri,
                    protocol: builder.build().expect("protocol builds"),
                    channels,
                    shares,
                    secrets,
                    user_secrets,
                    transport,
                    runtime: Builder::new_current_thread()
                        .build()
                        .expect("runtime"),
                }
            }
        }

        impl Node for $name {
            fn label(&self) -> &'static str {
                self.label
            }

            fn uri(&self) -> &'static str {
                self.uri
            }

            fn create_contact(&mut self, channel: u64) -> Vec<u8> {
                let contact = self
                    .runtime
                    .block_on(self.protocol.create_contact(
                        Some($lib::types::ChannelId(channel)),
                        $proto::ContactMode::InlineKeys,
                        None,
                    ))
                    .expect("contact");
                contact.encode_to_vec()
            }

            fn scan(&mut self, kind: Kind, contact: &[u8]) -> Result<Vec<Ev>, String> {
                let contact = $proto::ContactMessage::decode(contact)
                    .expect("contact decodes");
                let kind = match kind {
                    Kind::Owner => $proto::SenderKind::Owner,
                    Kind::Helper => $proto::SenderKind::Helper,
                    Kind::ReplicaDestination => $proto::SenderKind::ReplicaDestination,
                };
                self.start($lib::protocol::DeRecFlow::Pairing {
                    kind,
                    contact,
                    peer_communication_info: HashMap::from([(
                        "name".to_owned(),
                        self.label.to_owned(),
                    )]),
                })
            }

            fn process(&mut self, bytes: &[u8]) -> Vec<Ev> {
                let events = match self.runtime.block_on(self.protocol.process(bytes)) {
                    Ok(events) => events,
                    Err(e) => return vec![Ev::Error(format!("{e:?}"))],
                };
                let mut out = Vec::new();
                for event in events {
                    out.push(Self::normalize(&event));
                    if let $lib::protocol::DeRecEvent::ActionRequired { action, .. } = event {
                        match self.runtime.block_on(self.protocol.accept(action)) {
                            Ok(accepted) => out.extend(Self::events(&accepted)),
                            Err(e) => out.push(Ev::Error(format!("accept: {e:?}"))),
                        }
                    }
                }
                out
            }

            fn drain(&mut self) -> Vec<(String, Vec<u8>)> {
                self.transport
                    .sent
                    .lock()
                    .unwrap()
                    .drain(..)
                    .map(|(endpoints, bytes)| (endpoints[0].uri.clone(), bytes))
                    .collect()
            }

            fn fingerprint(&mut self, channel: u64) -> String {
                self.runtime
                    .block_on(
                        self.protocol
                            .get_fingerprint($lib::types::ChannelId(channel)),
                    )
                    .expect("fingerprint")
            }

            fn confirm(&mut self, channel: u64, fingerprint: &str) {
                self.runtime
                    .block_on(
                        self.protocol
                            .verify_fingerprint($lib::types::ChannelId(channel), fingerprint),
                    )
                    .expect("fingerprint confirmed");
            }

            fn publish(&mut self, payload: &[u8]) -> Result<Vec<Ev>, String> {
                self.start($lib::protocol::DeRecFlow::ProtectSecret {
                    secrets: vec![$lib::protocol::types::UserSecret {
                        id: vec![0x42],
                        name: "vault".to_owned(),
                        data: payload.to_vec(),
                    }],
                    description: Some("compat".to_owned()),
                    weights: HashMap::new(),
                    threshold: None,
                })
            }

            fn discover(&mut self) -> Result<Vec<Ev>, String> {
                self.start($lib::protocol::DeRecFlow::Discovery {
                    target: $lib::protocol::types::Target::All,
                })
            }

            fn unpair(&mut self, channel: u64) -> Result<Vec<Ev>, String> {
                self.start(node_impl!(@unpair $kind, $lib, channel))
            }

            fn unpair_replica(&mut self, replica_id: u64) -> Result<Vec<Ev>, String> {
                self.start($lib::protocol::DeRecFlow::UnpairReplica {
                    replica_id,
                    memo: None,
                })
            }

            fn helpers(&self) -> Vec<Chan> {
                let mut rows: Vec<Chan> = self
                    .channels
                    .helper_rows
                    .lock()
                    .unwrap()
                    .values()
                    .map(|row| Chan {
                        channel_id: row.channel_id.0,
                        info: row.communication_info.clone(),
                        status: format!("{:?}", row.status),
                    })
                    .collect();
                rows.sort_by_key(|row| row.channel_id);
                rows
            }

            fn members(&self) -> Vec<Member> {
                let mut rows: Vec<Member> = self
                    .channels
                    .member_rows
                    .lock()
                    .unwrap()
                    .values()
                    .map(|row| Member {
                        replica_id: row.replica_id.0,
                        channel_id: row.channel_id.0,
                        role: format!("{:?}", row.role),
                    })
                    .collect();
                rows.sort_by_key(|row| row.replica_id);
                rows
            }

            fn snapshot(&self) -> Option<(u32, Vec<Vec<u8>>)> {
                self.user_secrets
                    .data
                    .lock()
                    .unwrap()
                    .get(&SECRET_ID)
                    .map(|latest| {
                        (
                            latest.version,
                            latest.secrets.iter().map(|s| s.data.clone()).collect(),
                        )
                    })
            }

            fn stored_versions(&self, channel: u64) -> Vec<u32> {
                let mut versions: Vec<u32> = self
                    .shares
                    .data
                    .lock()
                    .unwrap()
                    .keys()
                    .filter(|(s, c, _)| *s == SECRET_ID && *c == channel)
                    .map(|(_, _, v)| *v)
                    .collect();
                versions.sort_unstable();
                versions
            }

            fn epoch(&self, channel: u64) -> u32 {
                node_impl!(@epoch $kind, self, channel)
            }
        }
    };
}

node_impl!(
    current,
    Current,
    derec_library,
    derec_proto,
    protocol_doubles
);

impl Current {
    /// Start `flow` and keep the library's own error.
    fn start_typed(&mut self, flow: DeRecFlow) -> Result<Vec<String>, Error> {
        self.runtime
            .block_on(self.protocol.start(flow))
            .map(|events| events.iter().map(|e| format!("{e:?}")).collect())
    }

    /// Process `bytes` and keep the library's own error.
    fn process_typed(&mut self, bytes: &[u8]) -> Result<Vec<String>, ProcessError> {
        self.runtime
            .block_on(self.protocol.process(bytes))
            .map(|events| events.iter().map(|e| format!("{e:?}")).collect())
    }
}

/// A device of either version.
fn device<R: Spawn>(
    release: bool,
    label: &'static str,
    uri: &'static str,
    settings: Settings,
) -> Box<dyn Node> {
    if release {
        Box::new(R::spawn(label, uri, settings))
    } else {
        Box::new(Current::spawn(label, uri, settings))
    }
}

/// Deliver every envelope any device sent to the device it names, and
/// whatever those send in turn, until nothing is left in flight. The events
/// each device reported, in device order.
fn pump(nodes: &mut [&mut Device]) -> Vec<Vec<Ev>> {
    let mut seen: Vec<Vec<Ev>> = nodes.iter().map(|_| Vec::new()).collect();
    let mut queue: VecDeque<(String, Vec<u8>)> = VecDeque::new();
    let mut delivered = 0;
    loop {
        for node in nodes.iter_mut() {
            queue.extend(node.drain());
        }
        let Some((uri, bytes)) = queue.pop_front() else {
            break;
        };
        delivered += 1;
        assert!(delivered < 500, "the exchange does not settle");
        let at = nodes
            .iter()
            .position(|node| node.uri() == uri)
            .unwrap_or_else(|| panic!("no device at {uri}"));
        let events = nodes[at].process(&bytes);
        seen[at].extend(events);
    }
    seen
}

/// [`pump`], failing on any refusal, failure or unread message.
fn pump_clean(nodes: &mut [&mut Device]) -> Vec<Vec<Ev>> {
    pump_allowing(nodes, None)
}

/// [`pump`], failing on any refusal, failure or unread message except an
/// error at device `allowed.0` whose text contains `allowed.1`.
fn pump_allowing(nodes: &mut [&mut Device], allowed: Option<(usize, &str)>) -> Vec<Vec<Ev>> {
    let labels: Vec<&str> = nodes.iter().map(|node| node.label()).collect();
    let seen = pump(nodes);
    for (at, (label, events)) in labels.iter().zip(&seen).enumerate() {
        let trouble: Vec<&Ev> = events
            .iter()
            .filter(|e| e.is_trouble())
            .filter(|e| {
                !matches!(
                    (allowed, e),
                    (Some((device, needle)), Ev::Error(text)) if device == at && text.contains(needle)
                )
            })
            .collect();
        assert!(trouble.is_empty(), "{label}: {trouble:#?}");
    }
    seen
}

/// What a device that has already left reports for a message on the
/// channel it dropped.
const LEFT: &str = "unknown channel_id";

/// Pair device `scanner` from a contact device `creator` made on
/// `contact_channel`, delivering whatever else that sets off among `nodes`;
/// the channel both sides settled on.
fn pair(
    nodes: &mut [&mut Device],
    creator: usize,
    scanner: usize,
    kind: Kind,
    contact_channel: u64,
) -> u64 {
    let contact = nodes[creator].create_contact(contact_channel);
    nodes[scanner].scan(kind, &contact).expect("pairing starts");
    let seen = pump_clean(nodes);
    let settled: Vec<u64> = [creator, scanner]
        .iter()
        .map(|at| {
            let events = &seen[*at];
            events
                .iter()
                .find_map(|e| match e {
                    Ev::PairingCompleted {
                        channel_id,
                        pairing_channel_id,
                    } if *pairing_channel_id == contact_channel => Some(*channel_id),
                    _ => None,
                })
                .unwrap_or_else(|| panic!("both sides complete the pairing: {events:#?}"))
        })
        .collect();
    assert_eq!(settled[0], settled[1], "both sides settle on one channel");
    settled[0]
}

/// The application confirming a replica pairing on devices `a` and `b`.
fn confirm_both(nodes: &mut [&mut Device], a: usize, b: usize, channel: u64) {
    let fa = nodes[a].fingerprint(channel);
    let fb = nodes[b].fingerprint(channel);
    assert_eq!(fa, fb, "both sides derive one fingerprint");
    nodes[a].confirm(channel, &fb);
    nodes[b].confirm(channel, &fa);
}

fn holds(node: &dyn Node, payload: &[u8]) -> bool {
    node.snapshot()
        .is_some_and(|(_, payloads)| payloads.iter().any(|p| p == payload))
}

fn paired_channels(node: &dyn Node) -> Vec<u64> {
    node.helpers()
        .into_iter()
        .filter(|c| c.status == "Paired")
        .map(|c| c.channel_id)
        .collect()
}

fn source_of(node: &dyn Node) -> Vec<u64> {
    node.members()
        .into_iter()
        .filter(|m| m.role == "Source")
        .map(|m| m.replica_id)
        .collect()
}

fn as_nodes(nodes: &mut [Box<dyn Node>]) -> Vec<&mut Device> {
    nodes.iter_mut().map(|node| node.as_mut()).collect()
}

/// An owner and two helpers, each helper paired from the owner's contact.
/// `release` names which of the three run the release.
fn owner_with_helpers<R: Spawn>(
    release: [bool; 3],
    settings: [Settings; 3],
) -> (Vec<Box<dyn Node>>, [u64; 2]) {
    let mut nodes = vec![
        device::<R>(release[0], "owner", OWNER, settings[0]),
        device::<R>(release[1], "helper-a", HELPER_A, settings[1]),
        device::<R>(release[2], "helper-b", HELPER_B, settings[2]),
    ];
    let a = pair(&mut as_nodes(&mut nodes), 0, 1, Kind::Helper, 101);
    let b = pair(&mut as_nodes(&mut nodes), 0, 2, Kind::Helper, 102);
    (nodes, [a, b])
}

fn publish_and_settle(nodes: &mut [Box<dyn Node>], publisher: usize, payload: &[u8]) {
    nodes[publisher].publish(payload).expect("the round starts");
    pump_clean(&mut as_nodes(nodes));
}

// --- Owner and helper ----------------------------------------------------

/// Pairing completes with this build as owner or helper, creating the
/// contact or scanning it, and this build stores the release's free-form
/// entries with the four capability keys at their defaults.
fn pairs_and_stores_the_defaults<R: Spawn>() {
    for (current_creates, current_is_owner) in
        [(true, true), (true, false), (false, true), (false, false)]
    {
        let (current_uri, release_uri) = if current_is_owner {
            (OWNER, HELPER_A)
        } else {
            (HELPER_A, OWNER)
        };
        let mut current = Current::spawn("current", current_uri, Settings::default());
        let mut release = R::spawn("release", release_uri, Settings::default());
        let scanner_is_owner = current_creates != current_is_owner;
        let kind = if scanner_is_owner {
            Kind::Owner
        } else {
            Kind::Helper
        };
        let channel = if current_creates {
            pair(&mut [&mut current, &mut release], 0, 1, kind, 7)
        } else {
            pair(&mut [&mut release, &mut current], 0, 1, kind, 7)
        };

        let stored = current.helpers();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].channel_id, channel);
        assert_eq!(stored[0].status, "Paired");
        let mut expected: HashMap<String, String> = DEFAULT_CAPABILITIES
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        expected.insert("name".to_owned(), "release".to_owned());
        assert_eq!(
            stored[0].info, expected,
            "current creates: {current_creates}, is owner: {current_is_owner}"
        );

        let theirs = release.helpers();
        assert_eq!(theirs.len(), 1);
        assert_eq!(theirs[0].status, "Paired");
        assert_eq!(
            theirs[0].info.get("name").map(String::as_str),
            Some("current")
        );
    }
}

/// A rotating owner keeps the release helper's channel at epoch 0 while it
/// advances a helper that follows; a release owner never moves a rotating
/// helper of this build off epoch 0.
fn sharing_round_with_preferred_rotation_keeps_epoch_0<R: Spawn>() {
    let rotating = Settings::rotating(Rotation::Preferred);

    let (mut nodes, [release_channel, current_channel]) = owner_with_helpers::<R>(
        [false, true, false],
        [rotating, Settings::default(), rotating],
    );
    for round in [b"one".as_slice(), b"two", b"three"] {
        publish_and_settle(&mut nodes, 0, round);
    }
    let latest = nodes[0].snapshot().expect("the owner holds its vault").0;
    assert_eq!(
        nodes[0].epoch(release_channel),
        0,
        "the release never rotates"
    );
    assert!(
        nodes[0].epoch(current_channel) > 0,
        "a following helper rotates"
    );
    assert_eq!(
        nodes[2].epoch(current_channel),
        nodes[0].epoch(current_channel)
    );
    assert!(nodes[1].stored_versions(release_channel).contains(&latest));
    assert!(nodes[2].stored_versions(current_channel).contains(&latest));

    let (mut nodes, [a, b]) = owner_with_helpers::<R>(
        [true, false, false],
        [Settings::default(), rotating, rotating],
    );
    for round in [b"one".as_slice(), b"two", b"three"] {
        publish_and_settle(&mut nodes, 0, round);
    }
    let latest = nodes[0].snapshot().expect("the owner holds its vault").0;
    assert_eq!(nodes[1].epoch(a), 0);
    assert_eq!(nodes[2].epoch(b), 0);
    assert!(nodes[1].stored_versions(a).contains(&latest));
    assert!(nodes[2].stored_versions(b).contains(&latest));
}

/// An owner of either version unpairs a helper of the other: the release's
/// unpair names no channel, and this build's answer to it names one the
/// release ignores.
fn ordinary_unpair_both_directions<R: Spawn>() {
    for owner_is_release in [false, true] {
        let mut owner = device::<R>(owner_is_release, "owner", OWNER, Settings::default());
        let mut helper = device::<R>(!owner_is_release, "helper", HELPER_A, Settings::default());
        let channel = pair(
            &mut [owner.as_mut(), helper.as_mut()],
            0,
            1,
            Kind::Helper,
            9,
        );

        owner.unpair(channel).expect("unpair starts");
        let seen = pump_clean(&mut [owner.as_mut(), helper.as_mut()]);

        assert!(
            seen[1]
                .iter()
                .any(|e| matches!(e, Ev::Unpaired { channel_id } if *channel_id == channel)),
            "the helper unpairs (owner is release: {owner_is_release}): {:#?}",
            seen[1]
        );
        assert!(paired_channels(owner.as_ref()).is_empty());
        assert!(paired_channels(helper.as_ref()).is_empty());
    }
}

/// A discovery answer from the release names no channel for its versions;
/// this build accepts each entry with channel 0. The release reads this
/// build's answer the same way it reads its own.
fn discovery_with_channel_0_is_accepted<R: Spawn>() {
    for owner_is_release in [false, true] {
        let (mut nodes, _) = owner_with_helpers::<R>(
            [owner_is_release, !owner_is_release, !owner_is_release],
            [Settings::default(); 3],
        );
        publish_and_settle(&mut nodes, 0, b"listed");
        let latest = nodes[0].snapshot().expect("the owner holds its vault").0;

        nodes[0].discover().expect("discovery starts");
        let seen = pump_clean(&mut as_nodes(&mut nodes));

        let answers: Vec<&Vec<(u64, u32, Option<u64>)>> = seen[0]
            .iter()
            .filter_map(|e| match e {
                Ev::SecretsDiscovered { entries } => Some(entries),
                _ => None,
            })
            .collect();
        assert_eq!(answers.len(), 2, "one answer per helper: {:#?}", seen[0]);
        for entries in answers {
            assert!(
                entries
                    .iter()
                    .any(|(secret, version, _)| *secret == SECRET_ID && *version == latest),
                "{entries:?}"
            );
            if !owner_is_release {
                assert!(
                    entries.iter().all(|(_, _, channel)| *channel == Some(0)),
                    "a release names no channel: {entries:?}"
                );
            }
        }
    }
}

/// A linked unpair toward a release helper is refused before anything is
/// sent or stored: the release would drop the channel it arrives on.
fn linked_unpair_toward_the_release_is_refused_locally<R: Spawn>() {
    let mut owner = Current::spawn("owner", OWNER, Settings::default());
    let mut helper = R::spawn("helper", HELPER_A, Settings::default());
    let channel = pair(&mut [&mut owner, &mut helper], 0, 1, Kind::Helper, 11);

    let refused = owner
        .start_typed(DeRecFlow::Unpair {
            channel_id: ChannelId(channel),
            memo: None,
            linked_channel_id: Some(ChannelId(0xDEAD)),
        })
        .expect_err("refused locally");

    assert!(
        matches!(
            refused,
            Error::UnsupportedByPeer {
                channel_id,
                feature: "linked_unpair",
            } if channel_id == ChannelId(channel)
        ),
        "{refused:?}"
    );
    assert!(owner.drain().is_empty(), "nothing is sent");
    assert_eq!(paired_channels(&owner), vec![channel]);
    assert_eq!(paired_channels(&helper), vec![channel]);
}

fn refusal(events: &[Ev]) -> Option<(i32, &str)> {
    events.iter().find_map(|e| match e {
        Ev::PairingRefused { status, error_code } => Some((*status, error_code.as_str())),
        _ => None,
    })
}

fn is_rotation_refusal(error: &ProcessError) -> bool {
    matches!(
        error.source,
        Error::Pairing(PairingError::IncompatibleKeyRotation { .. })
    )
}

/// A device requiring key rotation never pairs with a release: as the
/// contact's creator it answers with `INCOMPATIBLE_KEY_ROTATION`; as an owner
/// scanning the release's contact it refuses the answer and unpairs the
/// channel the release has just stored; as a helper or replica scanner it
/// abandons its side and sends nothing.
fn required_rotation_refuses_the_release<R: Spawn>() {
    let required = Settings::rotating(Rotation::Required);

    // This build creates the contact, as owner and as helper.
    for kind in [Kind::Helper, Kind::Owner] {
        let mut current = Current::spawn("current", OWNER, required);
        let mut release = R::spawn("release", HELPER_A, Settings::default());
        let contact = current.create_contact(21);
        release.scan(kind, &contact).expect("pairing starts");
        let seen = pump(&mut [&mut current, &mut release]);

        assert_eq!(
            refusal(&seen[0]),
            Some((
                StatusEnum::IncompatibleKeyRotation as i32,
                "incompatible_key_rotation"
            )),
            "{:#?}",
            seen[0]
        );
        assert!(
            seen[1].iter().any(|e| matches!(e, Ev::Error(_))),
            "the release is told: {:#?}",
            seen[1]
        );
        assert!(current.helpers().is_empty());
        assert!(paired_channels(&release).is_empty());
    }

    // This build scans the release's contact as owner.
    {
        let mut current = Current::spawn("current", OWNER, required);
        let mut release = R::spawn("release", HELPER_A, Settings::default());
        let contact = release.create_contact(22);
        current.scan(Kind::Owner, &contact).expect("pairing starts");
        let response = answer_from(&mut current, &mut release);
        let error = current
            .process_typed(&response)
            .expect_err("the answer is refused");
        assert!(is_rotation_refusal(&error), "{error:?}");
        assert!(paired_channels(&current).is_empty());
        assert_eq!(paired_channels(&release).len(), 1);

        let seen = pump(&mut [&mut current, &mut release]);
        assert!(
            seen[1].iter().any(|e| matches!(e, Ev::Unpaired { .. })),
            "the release is unpaired: {:#?}",
            seen[1]
        );
        assert!(paired_channels(&release).is_empty());
        assert!(
            !seen[0].is_empty()
                && seen[0]
                    .iter()
                    .all(|e| matches!(e, Ev::Error(e) if e.contains("unknown channel_id"))),
            "the release's answer to the unpair finds no channel: {:#?}",
            seen[0]
        );
    }

    // This build scans the release's contact as helper, and as a replica
    // destination.
    for kind in [Kind::Helper, Kind::ReplicaDestination] {
        let (current_settings, release_settings) = match kind {
            Kind::ReplicaDestination => (
                Settings {
                    replica_id: Some(FIRST_ID),
                    rotation: Rotation::Required,
                },
                Settings::replica(SOURCE_ID),
            ),
            _ => (required, Settings::default()),
        };
        let mut current = Current::spawn("current", HELPER_A, current_settings);
        let mut release = R::spawn("release", OWNER, release_settings);
        let contact = release.create_contact(23);
        current.scan(kind, &contact).expect("pairing starts");
        let response = answer_from(&mut current, &mut release);
        let error = current
            .process_typed(&response)
            .expect_err("the answer is refused");
        assert!(is_rotation_refusal(&error), "{kind:?}: {error:?}");
        assert!(current.helpers().is_empty());
        assert!(current.members().is_empty());
        assert!(current.drain().is_empty(), "{kind:?} sends nothing");
    }

    // This build creates the contact as a replica source.
    {
        let mut current = Current::spawn(
            "current",
            SOURCE,
            Settings {
                replica_id: Some(SOURCE_ID),
                rotation: Rotation::Required,
            },
        );
        let mut release = R::spawn("release", FIRST, Settings::replica(FIRST_ID));
        let contact = current.create_contact(24);
        release
            .scan(Kind::ReplicaDestination, &contact)
            .expect("pairing starts");
        let seen = pump(&mut [&mut current, &mut release]);
        assert_eq!(
            refusal(&seen[0]).map(|(status, _)| status),
            Some(StatusEnum::IncompatibleKeyRotation as i32),
            "{:#?}",
            seen[0]
        );
        assert!(current.members().is_empty());
    }
}

/// Deliver this build's pairing request to the release and hand back the
/// release's answer, for the caller to process with the library's own
/// error.
fn answer_from<N: Node>(current: &mut Current, release: &mut N) -> Vec<u8> {
    for (_, bytes) in current.drain() {
        let events = release.process(&bytes);
        assert!(!events.iter().any(Ev::is_trouble), "{events:#?}");
    }
    let mut sent = release.drain();
    assert_eq!(sent.len(), 1, "the release answers once");
    sent.pop().expect("an answer").1
}

/// The recoverable secret this build writes without key epochs decodes in
/// the release unchanged, and the release's encoding of it decodes here to
/// the same secret.
fn a_1_0_secret_without_epochs_decodes_in_the_release(
    decode_in_release: fn(&[u8]) -> Result<Vec<u8>, String>,
) {
    let secret = sample_secret(0);
    let reencoded = decode_in_release(&encode_secret(&secret)).expect("the release decodes it");
    assert_eq!(
        decode_secret(&reencoded).expect("this build decodes the release's encoding"),
        secret
    );

    let rotated = sample_secret(3);
    let dropped =
        decode_in_release(&encode_secret(&rotated)).expect("an epoch is an unknown field");
    assert_eq!(
        decode_secret(&dropped).expect("decodes"),
        secret,
        "the release drops the epochs and keeps the rest"
    );
}

fn sample_secret(epoch: u32) -> Secret {
    let endpoint = |uri: &str| {
        vec![TransportProtocol {
            uri: uri.to_owned(),
            protocol: Protocol::Https as i32,
        }]
    };
    Secret {
        helpers: vec![HelperInfo {
            channel_id: 4242,
            transports: endpoint(HELPER_A),
            shared_key: vec![0xAB; 32],
            communication_info: HashMap::from([("name".to_owned(), "helper".to_owned())]),
            weight: 1,
            key_epoch: epoch,
        }],
        secrets: vec![UserSecret {
            id: vec![1, 2, 3],
            name: "vault".to_owned(),
            data: b"the secret".to_vec(),
        }],
        replicas: Some(Replicas {
            channel_id: 5001,
            shared_key: vec![0xCD; 32],
            members: vec![
                ReplicaInfo {
                    replica_id: SOURCE_ID,
                    transports: endpoint(SOURCE),
                    role: ReplicaRole::Source as i32,
                    communication_info: HashMap::new(),
                },
                ReplicaInfo {
                    replica_id: FIRST_ID,
                    transports: endpoint(FIRST),
                    role: ReplicaRole::Destination as i32,
                    communication_info: HashMap::new(),
                },
            ],
            key_epoch: epoch,
        }),
        threshold: None,
    }
}

// --- Replica group with one release member ---------------------------------

/// Where the release sits in a group of a source and two destinations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Seat {
    Source,
    First,
    Joiner,
}

const SEATS: [Seat; 3] = [Seat::Source, Seat::First, Seat::Joiner];
const IDS: [u64; 3] = [SOURCE_ID, FIRST_ID, JOINER_ID];

/// A source and two destinations with the release at `seat`: the first
/// destination's pairing forms the group, the joiner is handed over to it.
/// The group channel.
fn replica_group<R: Spawn>(seat: Seat, source: Settings) -> (Vec<Box<dyn Node>>, u64) {
    let mut nodes = vec![
        device::<R>(seat == Seat::Source, "source", SOURCE, source),
        device::<R>(
            seat == Seat::First,
            "first",
            FIRST,
            Settings::replica(FIRST_ID),
        ),
        device::<R>(
            seat == Seat::Joiner,
            "joiner",
            JOINER,
            Settings::replica(JOINER_ID),
        ),
    ];
    let mut group = 0;
    for (at, contact) in [(1, 31), (2, 32)] {
        let channel = pair(
            &mut as_nodes(&mut nodes),
            0,
            at,
            Kind::ReplicaDestination,
            contact,
        );
        confirm_both(&mut as_nodes(&mut nodes), 0, at, channel);
        pump_clean(&mut as_nodes(&mut nodes));
        publish_and_settle(&mut nodes, 0, format!("after pairing {at}").as_bytes());
        if at == 1 {
            group = channel;
        }
    }
    (nodes, group)
}

fn source_settings() -> Settings {
    Settings::replica(SOURCE_ID)
}

/// The group forms around the first pairing and the joiner is handed over
/// to it, whichever seat the release holds.
fn replica_pairing_and_handover<R: Spawn>() {
    for seat in SEATS {
        let (nodes, group) = replica_group::<R>(seat, source_settings());
        for node in &nodes {
            let members = node.members();
            assert_eq!(
                members.iter().map(|m| m.replica_id).collect::<Vec<_>>(),
                {
                    let mut ids = IDS.to_vec();
                    ids.sort_unstable();
                    ids
                },
                "{seat:?}: {} holds the whole roster",
                node.label()
            );
            assert!(
                members.iter().all(|m| m.channel_id == group),
                "{seat:?}: {} places every member on the group channel: {members:?}",
                node.label()
            );
            assert_eq!(source_of(node.as_ref()), vec![SOURCE_ID]);
        }
        for node in &nodes[1..] {
            assert!(holds(node.as_ref(), b"after pairing 2"), "{seat:?}");
        }
    }
}

/// Every later publish reaches every destination, whichever seat the
/// release holds.
fn replica_sync<R: Spawn>() {
    for seat in SEATS {
        let (mut nodes, _) = replica_group::<R>(seat, source_settings());
        for round in [b"sync one".as_slice(), b"sync two"] {
            publish_and_settle(&mut nodes, 0, round);
            let version = nodes[0].snapshot().expect("source vault").0;
            for node in &nodes[1..] {
                assert!(holds(node.as_ref(), round), "{seat:?}: {}", node.label());
                assert_eq!(node.snapshot().map(|s| s.0), Some(version), "{seat:?}");
            }
        }
    }
}

/// The source removes the joiner: the joiner drops everything, the first
/// destination drops the joiner when the roster without it arrives. The
/// release removes this build's joiner, or is the first destination.
fn unpair_replica<R: Spawn>() {
    for seat in [Seat::Source, Seat::First] {
        removes_the_joiner::<R>(seat);
    }
}

/// This build's source removes the release's joiner.
fn unpair_replica_removes_the_release_member<R: Spawn>() {
    removes_the_joiner::<R>(Seat::Joiner);
}

fn removes_the_joiner<R: Spawn>(seat: Seat) {
    {
        let (mut nodes, _) = replica_group::<R>(seat, source_settings());
        let before = nodes[1].snapshot().expect("first holds a vault").0;

        let started = nodes[0].unpair_replica(JOINER_ID).expect("removal starts");
        if seat != Seat::Source {
            assert!(
                started.iter().any(
                    |e| matches!(e, Ev::ReplicaRemoved { replica_id } if *replica_id == JOINER_ID)
                ),
                "{seat:?}: this build drops the member at once: {started:#?}"
            );
        }
        let mut seen = pump_clean(&mut as_nodes(&mut nodes));
        let removed_at_first = |seen: &[Vec<Ev>]| {
            seen[1]
                .iter()
                .any(|e| matches!(e, Ev::ReplicaRemoved { replica_id } if *replica_id == JOINER_ID))
        };
        if seat == Seat::Source && !removed_at_first(&seen) {
            // A release before 0.1.0 leaves the roster that completes the
            // removal to the application's next publish.
            nodes[0]
                .publish(b"after the removal")
                .expect("the roster is published");
            // The release still counts the joiner, which has left, among
            // the members its roster goes to.
            let more = pump_allowing(&mut as_nodes(&mut nodes), Some((2, LEFT)));
            for (all, more) in seen.iter_mut().zip(more) {
                all.extend(more);
            }
        }

        assert!(
            seen[2]
                .iter()
                .any(|e| matches!(e, Ev::SelfRemovedFromGroup)),
            "{seat:?}: the joiner is told: {:#?}",
            seen[2]
        );
        assert!(nodes[2].members().is_empty(), "{seat:?}");
        assert!(nodes[2].snapshot().is_none(), "{seat:?}");
        assert!(removed_at_first(&seen), "{seat:?}: {:#?}", seen[1]);
        // A release source before 0.1.0 keeps the removed member flagged
        // rather than dropped; only the destination's view is this build's.
        let remaining = if seat == Seat::Source { 1..2 } else { 0..2 };
        for node in &nodes[remaining] {
            assert_eq!(
                node.members()
                    .iter()
                    .map(|m| m.replica_id)
                    .collect::<Vec<_>>(),
                vec![SOURCE_ID, FIRST_ID],
                "{seat:?}: {}",
                node.label()
            );
        }
        assert!(
            nodes[1].snapshot().expect("first keeps its vault").0 > before,
            "{seat:?}: the removal publishes the roster"
        );
    }
}

/// The source leaves the group: one destination is promoted, both remaining
/// devices agree on it, and its next publish reaches the other.
fn source_handover<R: Spawn>() {
    for seat in SEATS {
        let (mut nodes, _) = replica_group::<R>(seat, source_settings());

        let started = nodes[0]
            .unpair_replica(SOURCE_ID)
            .expect("the source leaves");
        let promoted: Vec<u64> = started
            .iter()
            .filter_map(|e| match e {
                Ev::ReplicaSourceChanged { replica_id } => Some(*replica_id),
                _ => None,
            })
            .collect();
        // The remaining members acknowledge the departing roster to a source
        // that has already left.
        pump_allowing(&mut as_nodes(&mut nodes), Some((0, LEFT)));
        if seat == Seat::Source && source_of(nodes[1].as_ref()) == vec![SOURCE_ID] {
            // A release before 0.1.0 leaves the roster naming the successor
            // to the application's next publish.
            nodes[0]
                .publish(b"leaving")
                .expect("the roster is published");
            pump_allowing(&mut as_nodes(&mut nodes), Some((0, LEFT)));
        }

        let successor = source_of(nodes[1].as_ref());
        assert_eq!(successor.len(), 1, "{seat:?}: {:?}", nodes[1].members());
        assert_ne!(successor, vec![SOURCE_ID], "{seat:?}");
        assert_eq!(source_of(nodes[2].as_ref()), successor, "{seat:?}");
        assert_eq!(promoted, successor, "{seat:?}: the leaving source names it");

        let (publisher, other) = if successor[0] == FIRST_ID {
            (1, 2)
        } else {
            (2, 1)
        };
        nodes[publisher]
            .publish(b"from the successor")
            .expect("the successor publishes");
        pump_clean(&mut as_nodes(&mut nodes[1..]));
        assert!(
            holds(nodes[other].as_ref(), b"from the successor"),
            "{seat:?}"
        );
        for node in &nodes[1..] {
            assert_eq!(
                node.members()
                    .iter()
                    .map(|m| m.replica_id)
                    .collect::<Vec<_>>(),
                vec![FIRST_ID, JOINER_ID],
                "{seat:?}: {} dropped the source",
                node.label()
            );
        }
    }
}

/// A source of this build unpairs one of its helpers and republishes on its
/// own: the release destination receives the new version. A release has no
/// such republish, so only this build is the source here.
fn republish_after_removal<R: Spawn>() {
    let mut nodes = vec![
        device::<R>(false, "source", SOURCE, source_settings()),
        device::<R>(false, "helper-a", HELPER_A, Settings::default()),
        device::<R>(false, "helper-b", HELPER_B, Settings::default()),
        device::<R>(true, "first", FIRST, Settings::replica(FIRST_ID)),
    ];
    let group = pair(
        &mut as_nodes(&mut nodes),
        0,
        3,
        Kind::ReplicaDestination,
        41,
    );
    confirm_both(&mut as_nodes(&mut nodes), 0, 3, group);
    let a = pair(&mut as_nodes(&mut nodes), 0, 1, Kind::Helper, 42);
    pair(&mut as_nodes(&mut nodes), 0, 2, Kind::Helper, 43);
    publish_and_settle(&mut nodes, 0, b"with both helpers");
    let before = nodes[3]
        .snapshot()
        .expect("the destination holds a vault")
        .0;

    nodes[0].unpair(a).expect("unpair starts");
    pump_clean(&mut as_nodes(&mut nodes));

    let after = nodes[0].snapshot().expect("the source holds its vault").0;
    assert!(after > before, "the source republishes");
    assert_eq!(nodes[3].snapshot().map(|s| s.0), Some(after));
    assert!(holds(nodes[3].as_ref(), b"with both helpers"));
    assert!(!nodes[1].stored_versions(a).contains(&after));
}

/// While a release member is in the group, a rotating source advances no
/// channel, neither the group's nor a helper's that would follow; once the
/// release member is removed, both advance.
fn no_channel_rotates_while_a_release_member_is_present<R: Spawn>() {
    let rotating = Settings::rotating(Rotation::Preferred);
    let mut nodes = vec![
        device::<R>(
            false,
            "source",
            SOURCE,
            Settings {
                replica_id: Some(SOURCE_ID),
                rotation: Rotation::Preferred,
            },
        ),
        device::<R>(false, "helper-a", HELPER_A, rotating),
        device::<R>(false, "helper-b", HELPER_B, rotating),
        device::<R>(true, "first", FIRST, Settings::replica(FIRST_ID)),
    ];
    let group = pair(
        &mut as_nodes(&mut nodes),
        0,
        3,
        Kind::ReplicaDestination,
        51,
    );
    confirm_both(&mut as_nodes(&mut nodes), 0, 3, group);
    let a = pair(&mut as_nodes(&mut nodes), 0, 1, Kind::Helper, 52);
    let b = pair(&mut as_nodes(&mut nodes), 0, 2, Kind::Helper, 53);
    pump_clean(&mut as_nodes(&mut nodes));
    for round in [b"one".as_slice(), b"two", b"three"] {
        publish_and_settle(&mut nodes, 0, round);
    }
    for channel in [group, a, b] {
        assert_eq!(nodes[0].epoch(channel), 0, "channel {channel}");
    }
    assert!(holds(nodes[3].as_ref(), b"three"));

    nodes[0]
        .unpair_replica(FIRST_ID)
        .expect("the release member is removed");
    pump_clean(&mut as_nodes(&mut nodes));
    for round in [b"four".as_slice(), b"five"] {
        publish_and_settle(&mut nodes, 0, round);
    }
    assert!(nodes[0].epoch(a) > 0 && nodes[0].epoch(b) > 0);
}

// --- A group formed before key rotation ----------------------------------

impl Current {
    /// Drop the capability keys from every member row this device stores, as
    /// a release wrote them at pairing.
    fn forget_member_capabilities(&self) {
        for row in self.channels.member_rows.lock().unwrap().values_mut() {
            row.communication_info
                .retain(|key, _| !DEFAULT_CAPABILITIES.iter().any(|(k, _)| k == key));
        }
    }
}

/// A source, a destination and two helpers, every one of this build with
/// rotation `Preferred`, after `rounds` publications from the source. When
/// `formed_before` is set, the member rows lose their capability keys as soon
/// as the group's pairing completes, before any publication, as a group formed
/// on a release keeps them after its devices upgrade. When
/// `destination_publishes` is set, the destination publishes once before the
/// source's rounds. The epochs of the group channel and both helper channels
/// on the source, then of the group channel on the destination.
fn epochs_after_rounds(
    formed_before: bool,
    destination_publishes: bool,
    rounds: &[&[u8]],
) -> [u32; 4] {
    let replica = |replica_id| Settings {
        replica_id: Some(replica_id),
        rotation: Rotation::Preferred,
    };
    let rotating = Settings::rotating(Rotation::Preferred);
    let mut source = Current::spawn("source", SOURCE, replica(SOURCE_ID));
    let mut helper_a = Current::spawn("helper-a", HELPER_A, rotating);
    let mut helper_b = Current::spawn("helper-b", HELPER_B, rotating);
    let mut first = Current::spawn("first", FIRST, replica(FIRST_ID));
    let group = pair(
        &mut [&mut source, &mut helper_a, &mut helper_b, &mut first],
        0,
        3,
        Kind::ReplicaDestination,
        61,
    );
    if formed_before {
        source.forget_member_capabilities();
        first.forget_member_capabilities();
    }
    let mut nodes: [&mut Device; 4] = [&mut source, &mut helper_a, &mut helper_b, &mut first];
    confirm_both(&mut nodes, 0, 3, group);
    let a = pair(&mut nodes, 0, 1, Kind::Helper, 62);
    let b = pair(&mut nodes, 0, 2, Kind::Helper, 63);
    if destination_publishes {
        nodes[3]
            .publish(b"from the destination")
            .expect("the round starts");
        pump_clean(&mut nodes);
    }
    for round in rounds {
        nodes[0].publish(round).expect("the round starts");
        pump_clean(&mut nodes);
    }
    assert!(holds(&first, rounds.last().expect("a round")));
    [
        source.epoch(group),
        source.epoch(a),
        source.epoch(b),
        first.epoch(group),
    ]
}

/// A replica group formed on a release keeps its current key epoch on every
/// channel, the group's and the helpers', after all its devices upgrade and
/// rotate `Preferred`, however often the source publishes: a member's stance
/// comes from its pairing or from a roster that member published, and an
/// `UpdateChannelInfo` does not apply on the group channel. A publish from
/// the member carries its own row with its stance, after which the group
/// rotates. The same group formed on this build rotates from the start.
#[test]
fn a_group_formed_before_rotation_stays_frozen_until_every_member_publishes() {
    let rounds: [&[u8]; 3] = [b"one", b"two", b"three"];

    let fresh = epochs_after_rounds(false, false, &rounds);
    assert!(fresh.iter().all(|epoch| *epoch > 0), "{fresh:?}");

    let upgraded = epochs_after_rounds(true, false, &rounds);
    assert_eq!(upgraded, [0, 0, 0, 0]);

    let member_published = epochs_after_rounds(true, true, &rounds);
    assert!(
        member_published.iter().all(|epoch| *epoch > 0),
        "{member_published:?}"
    );
}

macro_rules! flows_with {
    ($module:ident, $old_crate:ident, $old_proto_crate:ident) => {
        mod $module {
            use super::*;
            use $old_crate as old;
            use $old_proto_crate as old_proto;

            #[allow(dead_code)]
            mod doubles {
                include!("support/release_doubles.rs");
            }

            node_impl!(release, Release, old, old_proto, doubles);

            fn decode_in_release(bytes: &[u8]) -> Result<Vec<u8>, String> {
                old::protocol::types::Secret::decode(bytes)
                    .map(|secret| secret.encode())
                    .map_err(|e| format!("{e:?}"))
            }

            #[test]
            fn pairs_and_stores_the_defaults() {
                super::pairs_and_stores_the_defaults::<Release>();
            }

            #[test]
            fn sharing_round_with_preferred_rotation_keeps_epoch_0() {
                super::sharing_round_with_preferred_rotation_keeps_epoch_0::<Release>();
            }

            #[test]
            fn ordinary_unpair_both_directions() {
                super::ordinary_unpair_both_directions::<Release>();
            }

            #[test]
            fn discovery_with_channel_0_is_accepted() {
                super::discovery_with_channel_0_is_accepted::<Release>();
            }

            #[test]
            fn linked_unpair_toward_the_release_is_refused_locally() {
                super::linked_unpair_toward_the_release_is_refused_locally::<Release>();
            }

            #[test]
            fn required_rotation_refuses_the_release() {
                super::required_rotation_refuses_the_release::<Release>();
            }

            #[test]
            fn a_1_0_secret_without_epochs_decodes_in_the_release() {
                super::a_1_0_secret_without_epochs_decodes_in_the_release(decode_in_release);
            }

            #[test]
            fn replica_pairing_and_handover() {
                super::replica_pairing_and_handover::<Release>();
            }

            #[test]
            fn replica_sync() {
                super::replica_sync::<Release>();
            }

            #[test]
            fn unpair_replica() {
                super::unpair_replica::<Release>();
            }

            #[test]
            fn unpair_replica_removes_the_release_member() {
                super::unpair_replica_removes_the_release_member::<Release>();
            }

            #[test]
            fn source_handover() {
                super::source_handover::<Release>();
            }

            #[test]
            fn republish_after_removal() {
                super::republish_after_removal::<Release>();
            }

            #[test]
            fn no_channel_rotates_while_a_release_member_is_present() {
                super::no_channel_rotates_while_a_release_member_is_present::<Release>();
            }
        }
    };
}

flows_with!(v0_0_10, derec_library_0_0_10, derec_proto_0_0_10);
flows_with!(v0_0_11, derec_library_0_0_11, derec_proto_0_0_11);
flows_with!(v0_1_0, derec_library_0_1_0, derec_proto_0_1_0);
