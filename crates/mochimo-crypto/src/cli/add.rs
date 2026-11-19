// Copyright (c) 2026 Adequate Systems HK Limited
// Licensed under the Mochimo Cryptocurrency Engine License Agreement 1.0; see LICENSE.md.

//! `add [--account <N>]`: store a derived account before it is funded.
//!
//! # Outside `Wallet::open`
//!
//! Like `create` and `restore`, this command holds a mutable store and so
//! never names a `Wallet` (`invariants.rs`'s CLI containment scan checks
//! this): it writes an ordinary account record through the keystore's
//! insert-only [`Keystore::add`] and asks no node, so it works offline and
//! air-gapped. The account it writes is an ordinary record — key position 0,
//! no spend reservation — identical in kind to what `create` writes for
//! account 0. The wallet's constructor partitions such an account as
//! *awaiting balance* at open, inferred from the record and the chain's
//! answer; nothing about the record marks it.
//!
//! # The default index
//!
//! Without `--account N` the index is the highest stored derived account
//! index plus one, so an operator never tracks indices. A persistent counter
//! was considered and rejected: it would need format space for no benefit
//! and would desync with restore-by-index. Skipped indices are harmless,
//! because indices are never removed.
//!
//! # What it refuses
//!
//! An account the store already holds, by tag — the keystore's insert-only
//! behavior (`Error::Exists`), which is also the backstop behind the
//! friendlier pre-check the command layer makes. A derived account cannot be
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

/// The highest stored derived account index, from the records alone.
///
/// Reads every account's view; imported and SDK accounts carry no index and
/// contribute none. `None` when the store holds no derived account, in which
/// case the next index is 0.
///
/// # Errors
///
/// Any error the store raises reading its records.
fn highest_stored_account_index<M: Medium>(store: &Keystore<M>) -> Result<Option<u32>> {
    let mut highest: Option<u32> = None;
    for tag in store.tags()? {
        if let Some(view) = store.view(&tag)? {
            if let Some(n) = view.account_index {
                highest = Some(match highest {
                    Some(h) if h >= n => h,
                    _ => n,
                });
            }
        }
    }
    Ok(highest)
}

/// The account index `add` derives when none was named: the highest stored
/// derived account index plus one, or 0 for a store with none.
///
/// # Errors
///
/// [`Error::Range`] when the highest stored index is `u32::MAX`, which has
/// no successor.
pub fn next_account_index<M: Medium>(store: &Keystore<M>) -> Result<u32> {
    match highest_stored_account_index(store)? {
        None => Ok(0),
        Some(h) => h.checked_add(1).ok_or(Error::Range {
            what: "account index",
            min: 0,
            max: u64::from(u32::MAX),
            got: u64::from(u32::MAX),
        }),
    }
}

/// Derive account `account` from `master` and store it, before it is funded.
///
/// The write is [`Keystore::add`]'s, insert-only: it refuses a tag, an
/// imported root or a key stream the store already holds. The command
/// layer's pre-check names the already-stored account for the page; the
/// store's own refusal is the backstop behind it.
///
/// # Errors
///
/// [`Error::Exists`] for an account the store already holds; the store's
/// other refusals for a store that cannot be written or a record whose
/// identity the master does not reproduce.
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
    store.add(account)?;
    Ok(Added {
        account: account_index,
        tag,
        address,
    })
}
