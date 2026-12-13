// Copyright (c) 2026 Adequate Systems HK Limited
// Licensed under the Mochimo Cryptocurrency Engine License Agreement 1.0; see LICENSE.md.

//! `add [--account <N>]`: store a derived account as new, before it is
//! funded.
//!
//! # Outside `Wallet::open`
//!
//! Like `create` and `restore`, this command holds a mutable store and so
//! never names a `Wallet` (`invariants.rs`'s CLI containment scan checks
//! this). It asks no node, so it works offline and air-gapped, and writes in
//! one commit through the keystore's insert-only `add_awaiting`: an ordinary
//! account record — key position 0, no spend reservation — and the account's
//! tag in the store's awaiting-balance mark.
//!
//! # The mark
//!
//! The mark is the only thing that lets the wallet's constructor partition
//! the account as *awaiting balance* while the chain answers *account not
//! found* for it; an unmarked account at key position 0, such as the one
//! `create` writes, is refused on that answer like any other. The mark is a
//! reserved wallet-metadata entry, so a store that held no metadata becomes
//! format version 5 with this commit, and builds that read version 4 and not
//! 5 refuse it until the chain has shown every marked account and the mark
//! is cleared (`Keystore::clear_awaiting`). This path is the only one that
//! marks; the library's consumers reach it through [`add_derived`] and
//! [`add_account`].
//!
//! # The default index
//!
//! Without `--account N` the index is the highest stored derived account
//! index plus one, so an operator never tracks indices. A persistent counter
//! was considered and rejected: it would need format space for no benefit
//! and would desync with restore-by-index. Skipped indices are harmless,
//! because indices are never removed.
//!
//! An index past the range `discover` searches by default
//! (`args::DISCOVER_DEFAULT_TO`) is one a recovery from the phrase finds
//! only by naming it, so the page warns whenever `add` stores one, named or
//! default, and says how far `discover` can reach and that past
//! `args::DISCOVER_MAX_TO` only `restore --account N` does. A default index
//! is the highest stored one plus one, so once an index has gone past the
//! range every later default follows it; the warning says that too, and
//! naming an index ends it. Nothing is refused for it: the index may be
//! deliberate. A store whose highest index is `u32::MAX` has no default, and
//! `add` without `--account N` is refused, naming the successor that does
//! not exist.
//!
//! # What it refuses
//!
//! An account the store already holds, by tag — the keystore's insert-only
//! behavior (`Error::Exists`), which is also the backstop behind the
//! friendlier pre-check [`add_derived`] makes. A derived account cannot be
//! added twice without being the same key stream, so the tag check is the
//! whole of the duplicate story. A store with no master seed is refused: an
//! account must be derivable to be added, and `import` is the route for key
//! material made elsewhere.

use crate::account::{Account, WotsIndex};
use crate::addr::{Address, Tag};
use crate::consts::SEED_LEN;
use crate::keystore::{Keystore, Medium};
use crate::{Error, Result, Secret};

/// What `add` stored. Holds no key material: the tag, the index asked for
/// and the address to fund.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Added {
    /// The account index the account was derived at.
    pub account: u32,
    /// The account's tag, as every later command addresses it.
    pub tag: Tag,
    /// The account's position-0 address, the one to fund.
    pub address: Address,
}

/// What `add` did with the index it was given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stored {
    /// The store already held the derived tag, so nothing was written.
    /// `index` is the key position the stored record sits at, for the page
    /// that names it.
    AlreadyStored {
        /// The index `add` was asked for.
        account: u32,
        /// The stored account's tag.
        tag: Tag,
        /// The key position the stored record sits at.
        index: WotsIndex,
    },
    /// A new account was written; see [`Added`].
    Added(Added),
}

/// The whole of `add`'s write path: the cheap tag pre-check that names an
/// already-stored account for the page, then the derive and the write.
///
/// The pre-check derives only the tag ([`crate::derive::derive_account_tag`],
/// a hash over the first key), so a refused `add` never pays for the full
/// account derivation, and an account already stored is neither written nor
/// marked. [`Keystore::add_awaiting`] remains the backstop: it is
/// insert-only, and the pre-check only makes the refusal name the record.
///
/// # Errors
///
/// The errors of [`add_account`].
pub fn add_derived<M: Medium>(
    store: &mut Keystore<M>,
    account_index: u32,
    master: &Secret<SEED_LEN>,
) -> Result<Stored> {
    let tag = crate::derive::derive_account_tag(master, account_index);
    match store.view(&tag) {
        Ok(Some(view)) => Ok(Stored::AlreadyStored {
            account: account_index,
            tag,
            index: view.wots_index,
        }),
        Ok(None) => Ok(Stored::Added(add_account(store, account_index, master)?)),
        Err(e) => Err(e),
    }
}

/// The account index `add` derives when none was named: the highest stored
/// derived account index plus one, or 0 for a store with none. The scan
/// behind "highest stored" is the keystore's own
/// ([`Keystore::highest_account_index`]); this function is only the policy.
///
/// # Errors
///
/// [`Error::Range`] when the highest stored index is `u32::MAX`, which has
/// no successor: the range error names the successor, one past the last
/// index there is, so an index must be named.
pub fn next_account_index<M: Medium>(store: &Keystore<M>) -> Result<u32> {
    match store.highest_account_index()? {
        None => Ok(0),
        Some(h) => h.checked_add(1).ok_or(Error::Range {
            what: "the next account index, one past the highest stored; name an index with --account",
            min: 0,
            max: u64::from(u32::MAX),
            got: u64::from(u32::MAX) + 1,
        }),
    }
}

/// Derive account `account` from `master` and store it as new, before it is
/// funded: the record and its awaiting-balance mark in one commit (module
/// doc, "The mark").
///
/// The write is [`Keystore::add_awaiting`]'s, insert-only: it refuses a tag,
/// an imported root or a key stream the store already holds, exactly as
/// [`Keystore::add`] does. [`add_derived`]'s pre-check names the
/// already-stored account for the page; the store's own refusal is the
/// backstop behind it.
///
/// # Errors
///
/// [`Error::Exists`] for an account the store already holds;
/// [`Error::AwaitingMarkFull`] when the mark has no room for another tag;
/// the store's other refusals for a store that cannot be written or a
/// record whose identity the master does not reproduce. Nothing is written
/// on any of them.
pub fn add_account<M: Medium>(
    store: &mut Keystore<M>,
    account_index: u32,
    master: &Secret<SEED_LEN>,
) -> Result<Added> {
    let account = Account::derive(master, account_index);
    let tag = account.tag();
    // The address at position 0, from the master through the restore path's
    // derivation — the store's own `address_at` answers only for stored
    // tags, and this account is not stored yet. `recon`'s module doc
    // establishes the two derivations' agreement. It is computed before the
    // write, so a page that cannot be printed is refused before the store
    // changes.
    let address = crate::recon::derived_address_at(master, account_index, WotsIndex::ZERO);
    store.add_awaiting(account)?;
    Ok(Added {
        account: account_index,
        tag,
        address,
    })
}
