// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! How a flow picks the channels it addresses.

use crate::types::ChannelId;

/// Selects which channels a flow targets.
#[derive(Debug, Clone)]
pub enum Target {
    /// Send to all paired channels (most common case).
    All,
    /// Send to a single channel.
    Single(ChannelId),
    /// Send to a specific set of channels.
    Many(Vec<ChannelId>),
}

impl Target {
    /// Narrow this target to the channels in `known`.
    ///
    /// A caller may name a channel this device never paired on, or one that
    /// has since been unpaired. Those ids are **dropped, not refused**: a
    /// target asks to reach whoever is reachable, and one stale id should
    /// not fail a fan-out to everyone else. A caller that needs to know an
    /// id went nowhere compares the returned length against what it asked
    /// for.
    ///
    /// Ordering differs by variant, deliberately:
    ///
    /// - [`Target::All`] and [`Target::Single`] follow `known`, which is the
    ///   order the channel store returned.
    /// - [`Target::Many`] follows the order the **caller** listed, so an
    ///   application that ranks its helpers keeps that ranking.
    pub fn filter(self, known: &[ChannelId]) -> Vec<ChannelId> {
        match self {
            Target::All => known.to_vec(),
            Target::Single(id) => known.iter().copied().filter(|k| *k == id).collect(),
            Target::Many(ids) => ids.into_iter().filter(|id| known.contains(id)).collect(),
        }
    }

    /// The ids this target names, for [`ChannelFilter::ids`](super::ChannelFilter::ids). Empty for
    /// [`Target::All`], which names none and so restricts nothing.
    ///
    /// Narrowing the listing by these does not replace [`Self::filter`]: the
    /// store decides which of them exist, `filter` decides the order they come
    /// back in.
    pub fn ids(&self) -> Vec<ChannelId> {
        match self {
            Target::All => Vec::new(),
            Target::Single(id) => vec![*id],
            Target::Many(ids) => ids.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(raw: &[u64]) -> Vec<ChannelId> {
        raw.iter().copied().map(ChannelId).collect()
    }

    /// `All` is every paired channel, in the order the store returned them.
    ///
    /// Order is asserted rather than membership: it decides the order a
    /// fan-out dispatches in, and therefore the order of the events an
    /// application sees back.
    #[test]
    fn all_keeps_every_known_channel_in_store_order() {
        let known = ids(&[30, 10, 20]);
        assert_eq!(Target::All.filter(&known), known);
    }

    #[test]
    fn single_yields_the_channel_when_it_is_known() {
        let known = ids(&[30, 10, 20]);
        assert_eq!(Target::Single(ChannelId(10)).filter(&known), ids(&[10]));
    }

    /// A caller may name a channel this device never paired on, or one that
    /// has since been unpaired. It is dropped rather than refused.
    #[test]
    fn single_yields_nothing_when_the_channel_is_unknown() {
        let known = ids(&[30, 10, 20]);
        assert!(Target::Single(ChannelId(99)).filter(&known).is_empty());
    }

    /// `Many` follows the **caller's** order, not the store's, so an
    /// application that ranks its helpers keeps that ranking.
    #[test]
    fn many_keeps_the_callers_order() {
        let known = ids(&[30, 10, 20]);
        assert_eq!(
            Target::Many(ids(&[20, 30])).filter(&known),
            ids(&[20, 30]),
            "the requested order must survive, not be re-sorted into store order"
        );
    }

    /// One stale id must not fail the fan-out to everyone else.
    #[test]
    fn many_drops_unknown_ids_and_keeps_the_rest() {
        let known = ids(&[30, 10, 20]);
        assert_eq!(
            Target::Many(ids(&[10, 99, 20])).filter(&known),
            ids(&[10, 20])
        );
    }

    #[test]
    fn a_target_naming_only_unknown_channels_yields_nothing() {
        let known = ids(&[30, 10, 20]);
        assert!(Target::Many(ids(&[98, 99])).filter(&known).is_empty());
    }

    /// A device with no paired channels reaches nobody, whatever it asked for.
    #[test]
    fn nothing_is_reachable_when_no_channel_is_known() {
        assert!(Target::All.filter(&[]).is_empty());
        assert!(Target::Single(ChannelId(10)).filter(&[]).is_empty());
        assert!(Target::Many(ids(&[10, 20])).filter(&[]).is_empty());
    }

    /// A duplicate in the request is not de-duplicated: the caller asked for
    /// it twice and the fan-out honours that literally.
    #[test]
    fn many_does_not_deduplicate_the_request() {
        let known = ids(&[10, 20]);
        assert_eq!(Target::Many(ids(&[10, 10])).filter(&known), ids(&[10, 10]));
    }
}
