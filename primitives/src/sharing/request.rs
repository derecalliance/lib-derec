// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use crate::extensions::derec_share::to_wire_subshares;
use crate::extensions::request_message::RequestMessageExt as _;
use crate::sharing::SharingError;
use crate::{
    derec_message::{DeRecMessageBuilder, current_timestamp, open_channel_message},
    error::Error,
    utils::{generate_seed, verify_timestamps},
};
use derec_cryptography::vss;
use derec_proto::{
    CommittedDeRecShare, DeRecMessage, DeRecShare, MessageBody, StoreShareRequestMessage,
    TransportProtocol, committed_de_rec_share::SiblingHash,
};
use derec_types::models::{ChannelId, ChannelKey, SharedKey, WeightedChannel};
use prost::Message;
use std::collections::HashMap;

/// Current share algorithm identifier embedded into [`derec_proto::StoreShareRequestMessage`].
///
/// At present the sharing flow uses the library's VSS-based share generation and
/// encodes that choice using the protocol value `0`.
pub const SHARE_ALGORITHM_VSS: i32 = 0;
/// `share` bytes carry a **full `Secret` payload** (`DeRecSecret` proto)
/// instead of a single VSS share fragment. Used on replica channels —
/// every replica holds an identical copy of the secret rather than a
/// reconstructable fragment of it.
///
/// Disambiguates the payload semantics on the wire; the receiver's
/// `Channel.peer_role` is the authoritative source of truth, but a distinct
/// `share_algorithm` value lets wire dumps and middle-boxes tell the two
/// payload shapes apart without channel-state context.
pub const SHARE_ALGORITHM_REPLICA_SECRET: i32 = 1;

/// What [`split`] returns.
pub struct SplitResult {
    /// One committed share per channel, holding as many subshares as the
    /// channel's weight.
    pub shares: HashMap<ChannelId, CommittedDeRecShare>,
}

/// What [`produce`] returns.
pub struct ProduceResult {
    /// Serialized outer [`derec_proto::DeRecMessage`] envelope carrying an encrypted
    /// [`derec_proto::StoreShareRequestMessage`] inner payload.
    pub envelope: Vec<u8>,
}

/// What [`extract`] returns.
pub struct ExtractResult {
    /// The decrypted store-share request.
    pub request: StoreShareRequestMessage,
}

/// Splits a secret into verifiable committed shares, one per Helper channel.
///
/// In DeRec, the *sharing* flow splits a secret into independently verifiable
/// shares using a Verifiable Secret Sharing (VSS) scheme. Each generated share is:
///
/// - Bound to a specific `secret_id` and `version`
/// - Committed using a Merkle commitment and proof
/// - Returned as a [`CommittedDeRecShare`] ready to be delivered to its Helper
///
/// To send a share to a Helper, pass the returned [`CommittedDeRecShare`] to
/// [`produce`] together with the Helper's shared key to produce the encrypted
/// delivery envelope.
///
/// # Weighted channels
///
/// Each entry of `channels` is a [`WeightedChannel`]: a Helper's [`ChannelId`]
/// together with its weight, the number of subshares (Shamir points) its share
/// carries. The caller lists **every** channel the secret is shared with,
/// giving an ordinary Helper weight `1`; there is no implicit default. Any
/// `threshold` subshares reconstruct the secret, so a Helper of weight `w`
/// counts as `w` Helpers toward the threshold.
///
/// # Deterministic channel/share assignment
///
/// The input `channels` slice is sorted by [`ChannelId`] before shares are assigned.
/// Generated VSS shares are assigned in that sorted order. Duplicate channel IDs are
/// rejected with [`SharingError::DuplicateChannelId`], whatever weights they carry.
/// Each channel's weight travels with its ID, so the subshare count a channel
/// receives is independent of the order `channels` is given in; sort order only
/// affects which subshares a channel is handed.
///
/// # Arguments
///
/// * `channels` - Slice of [`WeightedChannel`] entries, one per Helper. Each entry
///   receives a committed share holding `weight` subshares. Must not be empty.
///   Duplicate channel IDs are rejected. Every weight must satisfy
///   `1 <= weight < threshold`: a weight of `threshold` or more would let a single
///   Helper reconstruct the secret alone.
/// * `secret_id` - Identifier of the secret being protected. Embedded into each
///   generated share. Must not be empty.
/// * `version` - Logical version of this secret distribution. Embedded into each
///   generated share.
/// * `secret_data` - Raw secret bytes to split using VSS. Must not be empty.
/// * `threshold` - Minimum number of subshares required to reconstruct the secret.
///   Must satisfy `2 <= threshold <= total subshares`, where total subshares is the
///   sum of every channel's weight.
///
/// # Returns
///
/// On success returns [`SplitResult`] containing:
///
/// - `shares`: `HashMap<ChannelId, CommittedDeRecShare>` — one committed share per channel.
///
/// # Errors
///
/// Returns [`crate::error::Error`] (specifically `Error::Sharing(...)`) in the following cases:
///
/// - [`SharingError::EmptyChannels`] if `channels` is empty
/// - [`SharingError::EmptySecretData`] if `secret_data` is empty
/// - [`SharingError::DuplicateChannelId`] if `channels` contains any repeated ID
/// - [`SharingError::InvalidThreshold`] if `threshold < 2`, checked before any
///   weight is judged against it — a threshold below `2` admits no valid
///   weight, so this is reported as the threshold's fault
/// - [`SharingError::InvalidWeight`] if a weight is not in `1..threshold`; the
///   lowest such channel ID is reported
/// - [`SharingError::InvalidThreshold`] if `threshold > total subshares`,
///   checked only once every weight has passed
/// - [`SharingError::VssShareFailed`] if the underlying VSS algorithm fails
///
/// # Cost
///
/// Splitting stays cheap at any total, but reconstructing the secret does not:
/// reconstruction time grows quadratically with the total number of subshares.
/// Measured in release mode on a laptop, one recovery attempt takes about
/// 0.2 s at 200 subshares, 5.5 s at 1,000 and 87 s at 4,000. This function
/// applies no cap and nothing here signals the cost, so callers should bound
/// the total themselves — or use the orchestrator, which bounds it with
/// `DeRecProtocolBuilder::with_max_subshares`.
///
/// # Security Notes
///
/// - The caller is responsible for securely managing the original `secret_data`.
///
/// # Example
///
/// ```
/// use derec_primitives::sharing::request::{split, SplitResult};
/// use derec_types::models::{ChannelId, WeightedChannel};
///
/// // Channel 3 holds two subshares; the others hold one each.
/// let channels: [WeightedChannel; 3] = [(ChannelId(1), 1), (ChannelId(2), 1), (ChannelId(3), 2)];
///
/// let SplitResult { shares } = split(
///     &channels,
///     1,
///     1,
///     b"super_secret_value",
///     3,
/// ).expect("split failed");
///
/// assert_eq!(shares.len(), 3);
/// ```
#[cfg_attr(
    feature = "logging",
    tracing::instrument(
        skip_all,
        fields(
            channels_count = channels.len(),
            version = version,
            threshold = threshold,
            secret_data_len = secret_data.as_ref().len(),
        )
    )
)]
pub fn split(
    channels: &[WeightedChannel],
    secret_id: u64,
    version: u32,
    secret_data: impl AsRef<[u8]>,
    threshold: usize,
) -> Result<SplitResult, Error> {
    let secret_data = secret_data.as_ref();

    let ordered_channels = validate_split_inputs(channels, secret_data, threshold)?;

    let vss_shares = generate_vss_shares(secret_data, threshold, &ordered_channels)?;

    let shares = build_shares(ordered_channels, vss_shares, secret_id, version);

    #[cfg(feature = "logging")]
    tracing::info!("secret split into shares");

    Ok(SplitResult { shares })
}

/// Produces an encrypted [`derec_proto::DeRecMessage`] envelope wrapping a
/// [`CommittedDeRecShare`] as a [`derec_proto::StoreShareRequestMessage`] inner payload.
///
/// Call this once for each share returned by [`split`], providing the corresponding
/// Helper's shared key (established during pairing). The resulting wire bytes should be
/// sent to the Helper over the channel transport. On the Helper side, the inner
/// [`derec_proto::StoreShareRequestMessage`] extracted by [`extract`] must be retained
/// for future verification and recovery flows.
///
/// # Arguments
///
/// * `channel_id` - The Helper channel this share belongs to.
/// * `version` - Share-distribution version, matching the value passed to [`split`].
/// * `secret_id` - Identifier of the secret being distributed. Must match the value
///   passed to [`split`].
/// * `committed_share` - The share for this channel, as returned by [`split`].
/// * `keep_version` - The one version, other than `version`, the Helper keeps; it removes
///   every other version it holds on the channel. `0` keeps no other version.
/// * `description` - Human-readable description of this share distribution. May be empty.
/// * `channel_key` - The channel key and its epoch. The payload is encrypted
///   under the key and the envelope's `sequence` carries the epoch, so the
///   receiver can pick the key that opens it; see [`derec_types::models::ChannelKey`].
///
/// # Returns
///
/// On success returns [`ProduceResult`] containing:
///
/// - `envelope`: serialized [`derec_proto::DeRecMessage`] wire bytes carrying an encrypted
///   [`derec_proto::StoreShareRequestMessage`].
///
/// # Errors
///
/// Returns [`SharingError::InvalidKeepVersion`] if `keep_version` is not below `version`,
/// or [`crate::error::Error`] if envelope construction or symmetric encryption fails.
///
/// # Example
///
/// ```
/// use derec_primitives::sharing::request::{split, produce, SplitResult, ProduceResult};
/// use derec_types::models::ChannelId;
///
/// let channels = [(ChannelId(1), 1), (ChannelId(2), 1), (ChannelId(3), 1)];
/// let SplitResult { shares } = split(&channels, 1, 1, b"super_secret_value", 2)
///     .expect("split failed");
///
/// let shared_key = derec_types::models::SharedKey::new([42u8; 32]);
/// let channel_key = derec_types::models::ChannelKey::new(0, shared_key.clone());
/// let channel_id = ChannelId(1);
/// let committed_share = shares.get(&channel_id).expect("missing share");
///
/// let ProduceResult { envelope } =
///     produce(channel_id, 1, 1, committed_share, 0, "", &channel_key, &[])
///         .expect("produce failed");
///
/// assert!(!envelope.is_empty());
/// ```
#[allow(clippy::too_many_arguments)]
#[cfg_attr(
    feature = "logging",
    tracing::instrument(skip_all, fields(channel_id = channel_id.0, version = version))
)]
pub fn produce(
    channel_id: ChannelId,
    version: u32,
    secret_id: u64,
    committed_share: &CommittedDeRecShare,
    keep_version: u32,
    description: impl Into<String>,
    channel_key: &ChannelKey,
    reply_to: &[TransportProtocol],
) -> Result<ProduceResult, Error> {
    validate_keep_version(keep_version, version)?;

    let timestamp = current_timestamp();

    let reply_to_transports = reply_to.to_vec();
    let msg = StoreShareRequestMessage {
        share: committed_share.encode_to_vec(),
        share_algorithm: SHARE_ALGORITHM_VSS,
        version,
        keep_version,
        version_description: description.into(),
        timestamp: Some(timestamp),
        secret_id,
        reply_to_transports,
        replica_id: None,
    };

    let envelope = DeRecMessageBuilder::channel()
        .channel_id(channel_id)
        .timestamp(timestamp)
        .message_body(MessageBody::StoreShareRequest(msg))
        .encrypt(channel_key)?
        .build()?
        .encode_to_vec();

    #[cfg(feature = "logging")]
    tracing::info!("share request envelope produced");

    Ok(ProduceResult { envelope })
}

/// Checks that `keep_version` names a version older than `version`, the one
/// being shared, or is `0`.
///
/// `keep_version` is the older version a Helper must go on storing next to
/// `version`; `0` keeps none.
///
/// # Errors
///
/// [`SharingError::InvalidKeepVersion`] when `keep_version` is non-zero and
/// not below `version`.
pub fn validate_keep_version(keep_version: u32, version: u32) -> Result<(), SharingError> {
    if keep_version >= version && keep_version != 0 {
        return Err(SharingError::InvalidKeepVersion {
            keep_version,
            version,
        });
    }
    Ok(())
}

/// Decrypts and decodes an incoming [`StoreShareRequestMessage`] from an outer envelope.
///
/// Call this on the **Helper** side after receiving a sharing request from an Owner.
/// The function:
///
/// 1. Decodes the outer [`derec_proto::DeRecMessage`] envelope from `envelope_bytes`
/// 2. Decrypts and decodes the inner [`StoreShareRequestMessage`] using `shared_key`
/// 3. Validates the invariant `envelope.timestamp == request.timestamp`
/// 4. If the request carries a `reply_to`, validates it via
///    [`crate::transport::TransportProtocol::validate`] — same gate the
///    orchestrator runs and the FFI/WASM seams enforce. A mismatched scheme
///    or otherwise malformed peer-supplied endpoint is rejected here, so
///    callers handing the extracted request to
///    [`crate::sharing::response::produce`] can trust the
///    `reply_to` is structurally sound. Note the asymmetry: [`produce`]
///    on this side does NOT validate the application-supplied `reply_to`
///    on outbound requests; the FFI/WASM seams do, and Rust-direct callers
///    using [`produce`] are responsible for handing in a well-formed
///    `reply_to` themselves.
///
/// The extracted [`StoreShareRequestMessage`] should be passed to
/// [`crate::sharing::response::produce`] to build the acknowledgement
/// response. The Helper must also persist the [`StoreShareRequestMessage`] itself (e.g.
/// as serialized bytes via `.encode_to_vec()`) for future verification and recovery flows.
///
/// # Arguments
///
/// * `envelope_bytes` - Serialized [`derec_proto::DeRecMessage`] wire bytes received from
///   the Owner, as produced by [`produce`].
/// * `shared_key` - Previously established 32-byte symmetric channel key used to
///   decrypt the inner message.
///
/// # Returns
///
/// On success returns [`ExtractResult`] containing:
///
/// - `request`: the decrypted inner [`derec_proto::StoreShareRequestMessage`].
///
/// # Errors
///
/// Returns [`crate::error::Error`] if:
///
/// - `envelope_bytes` cannot be decoded as a valid [`derec_proto::DeRecMessage`]
/// - decryption or inner-message decoding fails
/// - the inner message is not a [`derec_proto::StoreShareRequestMessage`]
/// - `envelope.timestamp != request.timestamp`
/// - [`crate::error::Error::Transport`] if `request.reply_to` is present and fails
///   [`crate::transport::TransportProtocol::validate`] (unknown protocol
///   discriminant, mismatched scheme, oversize URI, etc.)
///
/// # Security Notes
///
/// - The decrypted [`derec_proto::StoreShareRequestMessage`] carries the committed share the
///   Helper must persist for future verification and recovery; treat it as sensitive material
///   and store it securely.
/// - **No freshness or replay protection.** The timestamp check
///   enforced here only binds the envelope to the inner body
///   (`envelope.timestamp == body.timestamp`). It does NOT enforce
///   a freshness window against the receiver's clock and does NOT
///   detect replays of a previously-captured ciphertext. Because
///   the channel key is long-lived, a recorded envelope stays
///   decryptable indefinitely. Callers MUST add a freshness window
///   and per-channel anti-replay (monotonic counter or nonce log)
///   on top before driving any side-effecting state off the parsed
///   body.
///
/// # Example
///
/// ```
/// use derec_primitives::sharing::request::{split, produce, extract, SplitResult, ProduceResult, ExtractResult};
/// use derec_types::models::ChannelId;
///
/// let channels = [(ChannelId(1), 1), (ChannelId(2), 1), (ChannelId(3), 1)];
/// let SplitResult { shares } = split(&channels, 1, 1, b"super_secret_value", 2)
///     .expect("split failed");
///
/// let channel_id = ChannelId(1);
/// let shared_key = derec_types::models::SharedKey::new([42u8; 32]);
/// let channel_key = derec_types::models::ChannelKey::new(0, shared_key.clone());
/// let committed_share = shares.get(&channel_id).expect("missing share");
///
/// let ProduceResult { envelope } =
///     produce(channel_id, 1, 1, committed_share, 0, "", &channel_key, &[])
///         .expect("produce failed");
///
/// let ExtractResult { request } = extract(&envelope, &shared_key).expect("extract failed");
///
/// assert_eq!(request.secret_id, 1);
/// assert_eq!(request.version, 1);
/// ```
#[cfg_attr(
    feature = "logging",
    tracing::instrument(skip_all, fields(envelope_len = envelope_bytes.len()))
)]
///
/// # Transport scheme is not checked here
///
/// The endpoint's structure is validated (length, control characters,
/// scheme/protocol consistency), but whether a plaintext `http://` endpoint
/// is *acceptable* is deployment policy and lives on the orchestrator — see
/// [`TransportPolicy`](crate::transport::TransportPolicy). A caller using
/// this primitive directly, rather than through
/// `DeRecProtocol`, owns that decision and
/// should run [`TransportPolicy::check_peer`](crate::transport::TransportPolicy::check_peer)
/// on any endpoint this returns.
pub fn extract(envelope_bytes: &[u8], shared_key: &SharedKey) -> Result<ExtractResult, Error> {
    let envelope = DeRecMessage::decode(envelope_bytes).map_err(Error::ProtobufDecode)?;

    let request = match open_channel_message(&envelope, shared_key)? {
        MessageBody::StoreShareRequest(message) => message,
        _ => {
            #[cfg(feature = "logging")]
            tracing::warn!("unexpected message type; expected StoreShareRequestMessage");
            return Err(Error::Invariant(
                "Invalid message. Expected: StoreShareRequestMessage",
            ));
        }
    };

    verify_timestamps(envelope.timestamp, request.timestamp)?;

    request.validate()?;

    #[cfg(feature = "logging")]
    tracing::info!("share request extracted and validated");

    Ok(ExtractResult { request })
}

fn generate_vss_shares(
    secret_data: &[u8],
    threshold: usize,
    ordered_channels: &[WeightedChannel],
) -> Result<Vec<vss::VSSShare>, SharingError> {
    let entropy = generate_seed::<32>();
    let t = threshold as u64;
    let weights: Vec<u64> = ordered_channels
        .iter()
        .map(|&(_, weight)| weight as u64)
        .collect();

    vss::share(t, &weights, secret_data, &entropy)
        .map_err(|source| SharingError::VssShareFailed { source })
}

fn build_shares(
    ordered_channels: Vec<WeightedChannel>,
    vss_shares: Vec<vss::VSSShare>,
    secret_id: u64,
    version: u32,
) -> HashMap<ChannelId, CommittedDeRecShare> {
    let mut shares = HashMap::with_capacity(ordered_channels.len());

    for ((channel_id, _), share) in ordered_channels.into_iter().zip(vss_shares) {
        let derec_share = DeRecShare {
            encrypted_secret: share.encrypted_secret.clone(),
            subshares: to_wire_subshares(&share.subshares),
            secret_id,
            version,
        };

        let committed_derec_share = CommittedDeRecShare {
            de_rec_share: derec_share.encode_to_vec(),
            commitment: share.commitment.clone(),
            merkle_path: share
                .merkle_path
                .iter()
                .map(|(is_left, hash)| SiblingHash {
                    is_left: *is_left,
                    hash: hash.clone(),
                })
                .collect(),
        };

        shares.insert(channel_id, committed_derec_share);
    }

    shares
}

fn validate_split_inputs(
    channels: &[WeightedChannel],
    secret_data: &[u8],
    threshold: usize,
) -> Result<Vec<WeightedChannel>, Error> {
    if channels.is_empty() {
        #[cfg(feature = "logging")]
        tracing::warn!("channels list is empty");
        return Err(SharingError::EmptyChannels.into());
    }

    if secret_data.is_empty() {
        #[cfg(feature = "logging")]
        tracing::warn!("secret_data is empty");
        return Err(SharingError::EmptySecretData.into());
    }

    let mut ordered_channels: Vec<WeightedChannel> = channels.to_vec();
    ordered_channels.sort_by_key(|&(channel_id, _)| channel_id);
    for pair in ordered_channels.windows(2) {
        if pair[0].0 == pair[1].0 {
            #[cfg(feature = "logging")]
            tracing::warn!("duplicate channel ID detected");
            return Err(SharingError::DuplicateChannelId(pair[0].0.into()).into());
        }
    }

    let channel_count = ordered_channels.len();
    let subshares = total_subshares(&ordered_channels);
    let invalid_threshold = || {
        #[cfg(feature = "logging")]
        tracing::warn!(
            threshold = threshold,
            channels = channel_count,
            subshares = subshares,
            "threshold out of valid range"
        );
        SharingError::InvalidThreshold {
            threshold,
            channels: channel_count,
            subshares,
        }
    };

    // A threshold below 2 admits no valid weight, so it is reported as the
    // threshold's fault before any weight is judged against it.
    if threshold < 2 {
        return Err(invalid_threshold().into());
    }

    for &(channel_id, weight) in &ordered_channels {
        validate_weight(channel_id, weight, threshold)?;
    }

    if threshold as u64 > subshares {
        return Err(invalid_threshold().into());
    }

    Ok(ordered_channels)
}

/// Checks that a channel's weight is in `1..threshold` — the same
/// `1 <= w < threshold` constraint [`derec_cryptography::vss::share`] enforces
/// per subshare-holder. A weight of `threshold` or more would let one Helper
/// reconstruct the secret alone; a weight of `0` would leave it holding no
/// subshare.
///
/// # Errors
///
/// [`SharingError::InvalidWeight`] naming `channel_id` when `weight` is `0`
/// or not below `threshold`.
pub fn validate_weight(
    channel_id: ChannelId,
    weight: u32,
    threshold: usize,
) -> Result<(), SharingError> {
    if weight == 0 || weight as u64 >= threshold as u64 {
        return Err(SharingError::InvalidWeight {
            channel_id: channel_id.into(),
            weight,
        });
    }
    Ok(())
}

/// The total number of subshares `channels` will hold: the sum of every
/// channel's weight.
pub fn total_subshares(channels: &[WeightedChannel]) -> u64 {
    channels.iter().map(|&(_, weight)| weight as u64).sum()
}
