// Copyright (c) 2026 Adequate Systems HK Limited
// Licensed under the Mochimo Cryptocurrency Engine License Agreement 1.0; see LICENSE.md.

//! `status <tag> [--scan-to <M>]` and `reconcile <tag> --advance-to <N>` or
//! `--rollback-to <N>`: the commands that act on a divergence, and so run
//! without opening a `Wallet`.
//!
//! `Wallet::open` refuses every operation on a diverged account and refuses a
//! store in which no account reconciled (I4), so these commands could not act
//! through it. They run on the `Keystore` directly through `recon`, as
//! `restore` does. The write is still gated:
//! [`recon::advance_after_operator_review`] takes an `OperatorAcknowledgement`
//! and [`recon::rollback_after_operator_review`] a `RollbackAcknowledgement`,
//! each built only from a `Divergence`; each re-runs the comparison under the
//! same scope and refuses a target the live divergence does not name.
//!
//! [`advance_acknowledged`] and [`rollback_acknowledged`] reconcile every
//! account first and return every report with the decision.
//!
//! Reconciling every account is also a sighting of each account `add`
//! stored as new that the chain shows, so the review clears their
//! awaiting-balance marks in one commit once its decision is made. For an
//! advance or a rollback that commit comes after the re-check has matched
//! and the last cancel check has passed, and before the move: a cancelled
//! review writes nothing, a failed clearing leaves every index where it
//! was, and a move that fails after it leaves the account unmarked and
//! diverged. A review whose re-check fails to match writes nothing either.
//! [`status`] clears the named account's mark the same way.
//!
//! No CLI command holds a `Wallet` and a mutable `Keystore` at once. The
//! commands that hold a mutable store (`create`, `restore`, `reconcile`)
//! never reach a signer; `invariants.rs::the_cli_cannot_reach_around_the_wallet`
//! checks this.

use crate::addr::{Address, Tag};
use crate::consts::SEED_LEN;
use crate::keystore::{Keystore, Medium};
use crate::mesh::{MeshClient, Transport};
use crate::recon::{
    self, AccountStatus, Cancel, Divergence, OperatorAcknowledgement, Progress, RollbackAcknowledgement, ScanScope,
    Unfinished,
};
use crate::{Error, Secret};

/// The diagnostic scope for an invocation: the default, or the ceiling raised
/// to walk `0..=to` when an index is given.
///
/// `to` is inclusive, so the ceiling is `to + 1`. The parser refuses
/// `u32::MAX`; `saturating_add` avoids a panic regardless.
pub fn scope_to(to: Option<u32>) -> ScanScope {
    match to {
        Some(m) => ScanScope::DIAGNOSTIC.with_ceiling(m.saturating_add(1)),
        None => ScanScope::DIAGNOSTIC,
    }
}

/// `status`: the comparison `Wallet::open` makes, for one account, reported
/// without refusing, including when the account is diverged.
///
/// It only reads. [`status`] is the command's form, which also makes the
/// awaiting-balance partition and clears a mark the chain has shown.
///
/// # Errors
///
/// Returns the account's [`Divergence`] when it does not reconcile.
#[allow(clippy::result_large_err)]
pub fn account_status<M: Medium, T: Transport>(
    store: &Keystore<M>,
    client: &MeshClient<T>,
    tag: &Tag,
    master: Option<&Secret<SEED_LEN>>,
    scan_to: Option<u32>,
) -> core::result::Result<AccountStatus, Divergence> {
    let access = recon::access_for(store, tag, master)?;
    recon::reconcile_account_with(store, client, tag, &access, &scope_to(scan_to), &recon::Cancel::NEVER)
}

/// What [`status`] found for one account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    /// The comparison [`account_status`] makes, and whether this call
    /// cleared the account's awaiting-balance mark because the chain showed
    /// the account.
    Compared {
        compared: core::result::Result<AccountStatus, Divergence>,
        cleared: bool,
    },
    /// The account is awaiting balance, as `Wallet::open` would partition
    /// it: `add` stored it as new and it is still marked and at key position
    /// 0, and the chain answered *account not found*. The address is the one
    /// it presents at position 0, the one to fund.
    Awaiting(Address),
}

/// `status` as the command runs it: [`account_status`], the
/// awaiting-balance partition `Wallet::open` makes for the account, and the
/// account's awaiting-balance mark cleared, in one commit before this
/// returns, when the chain shows it — as every path that asks the chain
/// does. An unmarked account is reported exactly as [`account_status`]
/// reports it, and its store is not written.
///
/// # Errors
///
/// [`Error::AwaitingMarkNotCleared`] when the clearing commit failed; the
/// store is poisoned then.
pub fn status<M: Medium, T: Transport>(
    store: &mut Keystore<M>,
    client: &MeshClient<T>,
    tag: &Tag,
    master: Option<&Secret<SEED_LEN>>,
    scan_to: Option<u32>,
) -> core::result::Result<Status, Error> {
    let compared = account_status(store, client, tag, master, scan_to);
    if let Err(Divergence::TagUnresolved { .. }) = &compared {
        if let Ok(access) = recon::access_for(store, tag, master) {
            if let Some(address) = recon::awaiting_balance_candidate(store, tag, &access) {
                return Ok(Status::Awaiting(address));
            }
        }
    }
    let shown = match &compared {
        Ok(_) => true,
        Err(d) => d.chain_showed_the_tag(),
    };
    let cleared = shown && !store.clear_awaiting(core::slice::from_ref(tag))?.is_empty();
    Ok(Status::Compared { compared, cleared })
}

/// Which way `reconcile` moves the named account's key index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// Forward, to the index the chain shows ahead of the local index.
    Advance,
    /// Backward, to the index the chain shows behind the local index.
    Rollback,
}

/// What `reconcile --rollback-to` shows the operator before it acts, with
/// `to` the index named.
#[must_use]
pub fn rollback_warning(to: u32) -> String {
    format!(
        "Live index on the network is {to}, and the local index is ahead of it. Are you sure you \
         want to rollback your index to {to}? If the network is unstable it is usually safer to \
         wait a couple hours, as rolling the Index backward may allow a double-spend of a \
         one-time use key. A third-spend completely erodes account security. So proceed \
         cautiously."
    )
}

/// What `reconcile` decided, after reading the whole store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The store advanced the named account to the acknowledged index.
    Advanced { index: u32 },
    /// The store rolled the named account back to the acknowledged index.
    RolledBack { index: u32 },
    /// The named account reconciles cleanly; there was nothing to move.
    NothingToReconcile(AccountStatus),
    /// The named account is awaiting balance, as `Wallet::open` would
    /// partition it: `add` stored it as new, it is still marked and at key
    /// position 0, and the chain answered *account not found*. It is not
    /// diverged, so there is no move to acknowledge.
    Awaiting,
    /// The named account is diverged and no advance was made. `target` is the
    /// index the live report names when it names one; `None` when advancing
    /// is not the remedy for this divergence (behind, unlocated, unreachable,
    /// a reservation the chain explains at neither key).
    NoAdvance { target: Option<u32> },
    /// The named account is diverged and no rollback was made. `target` is the
    /// index the live report names when it names one; `None` when rolling
    /// back is not the remedy for this divergence (ahead, unlocated,
    /// unreachable, a reservation the chain explains at neither key).
    NoRollback { target: Option<u32> },
    /// The store does not hold the tag.
    NotHeld,
}

/// What `reconcile` read and did: every diverged account's report before the
/// decision, in tag order, and the decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reviewed {
    /// The report of every account that did not reconcile, in tag order. An
    /// account awaiting balance is not diverged and has none.
    pub reports: Vec<Divergence>,
    /// The number of accounts in the store.
    pub accounts: usize,
    /// The accounts whose awaiting-balance mark this review cleared, in tag
    /// order, because the chain showed them. The clearing commit is made
    /// once the decision is made, ahead of the move when the decision is an
    /// advance or a rollback, and not at all when the review is cancelled
    /// or its re-check before the move fails to match. A move that fails
    /// after the clearing returns its error, and the marks stay cleared.
    pub cleared: Vec<Tag>,
    /// The decision.
    pub outcome: Outcome,
}

/// `reconcile`: reconciles every account, then advances the named one only
/// if the live report names exactly `advance_to`.
///
/// `advance_to` raises the walk's ceiling to `advance_to + 1`. If the chain
/// holds the address at `advance_to`, the report is
/// `Ahead { index: advance_to }` and the acknowledgement is built from it.
/// If the chain is at another index, or the walk finds nothing, nothing is
/// written.
///
/// # Errors
///
/// Returns an error if the store cannot be read or the advance fails. The
/// commit clearing the awaiting-balance marks of accounts the chain showed
/// is made ahead of the advance, so when it fails
/// ([`Error::AwaitingMarkNotCleared`]) no index has moved.
pub fn advance_acknowledged<M: Medium, T: Transport>(
    store: &mut Keystore<M>,
    client: &MeshClient<T>,
    tag: &Tag,
    master: Option<&Secret<SEED_LEN>>,
    advance_to: u32,
) -> core::result::Result<Reviewed, Error> {
    // `Cancel::NEVER` never stops, so the `cancelled` closure is never called.
    review_asking(store, client, tag, master, advance_to, Direction::Advance, &Cancel::NEVER, None, || Ok(()))
}

/// [`advance_acknowledged`] with cancellation: `cancel` is checked before
/// each account, at each position of each diagnostic walk, before the
/// write's re-check, and between that re-check's match and the write.
///
/// A cancel returns [`Unfinished::Cancelled`] and nothing has been written.
/// A cancel after the write is too late, and the call returns the advance.
///
/// # Errors
///
/// [`Unfinished::Cancelled`] on cancellation, otherwise the errors of
/// [`advance_acknowledged`].
pub fn advance_acknowledged_with<M: Medium, T: Transport>(
    store: &mut Keystore<M>,
    client: &MeshClient<T>,
    tag: &Tag,
    master: Option<&Secret<SEED_LEN>>,
    advance_to: u32,
    cancel: &Cancel<'_>,
) -> core::result::Result<Reviewed, Unfinished<Error>> {
    review_asking(store, client, tag, master, advance_to, Direction::Advance, cancel, None, || {
        Err(Unfinished::Cancelled)
    })
}

/// [`advance_acknowledged_with`], reporting [`Progress`] before each
/// account, every [`recon::PROGRESS_EVERY`] positions of each diagnostic
/// walk, and before the write's re-check walks the named account again.
///
/// # Errors
///
/// As [`advance_acknowledged_with`].
pub fn advance_acknowledged_with_progress<M: Medium, T: Transport>(
    store: &mut Keystore<M>,
    client: &MeshClient<T>,
    tag: &Tag,
    master: Option<&Secret<SEED_LEN>>,
    advance_to: u32,
    cancel: &Cancel<'_>,
    progress: &mut dyn FnMut(Progress),
) -> core::result::Result<Reviewed, Unfinished<Error>> {
    review_asking(store, client, tag, master, advance_to, Direction::Advance, cancel, Some(progress), || {
        Err(Unfinished::Cancelled)
    })
}

/// `reconcile --rollback-to`: reconciles every account, then rolls the named
/// one back only if the live report names exactly `rollback_to`, behind the
/// local index.
///
/// `rollback_to` sets the walk's ceiling to `rollback_to + 1`, as
/// `advance_to` does for an advance. The key at `rollback_to` has signed
/// before, so the account's next spend signs with it again.
///
/// # Errors
///
/// Returns an error if the store cannot be read or the rollback fails. As
/// for [`advance_acknowledged`], a failed commit clearing awaiting-balance
/// marks ([`Error::AwaitingMarkNotCleared`]) comes before the rollback, so
/// no index has moved then.
pub fn rollback_acknowledged<M: Medium, T: Transport>(
    store: &mut Keystore<M>,
    client: &MeshClient<T>,
    tag: &Tag,
    master: Option<&Secret<SEED_LEN>>,
    rollback_to: u32,
) -> core::result::Result<Reviewed, Error> {
    review_asking(store, client, tag, master, rollback_to, Direction::Rollback, &Cancel::NEVER, None, || Ok(()))
}

/// [`rollback_acknowledged`] with cancellation, checked where
/// [`advance_acknowledged_with`] checks it.
///
/// # Errors
///
/// [`Unfinished::Cancelled`] on cancellation, otherwise the errors of
/// [`rollback_acknowledged`].
pub fn rollback_acknowledged_with<M: Medium, T: Transport>(
    store: &mut Keystore<M>,
    client: &MeshClient<T>,
    tag: &Tag,
    master: Option<&Secret<SEED_LEN>>,
    rollback_to: u32,
    cancel: &Cancel<'_>,
) -> core::result::Result<Reviewed, Unfinished<Error>> {
    review_asking(store, client, tag, master, rollback_to, Direction::Rollback, cancel, None, || {
        Err(Unfinished::Cancelled)
    })
}

/// [`rollback_acknowledged_with`], reporting [`Progress`] as
/// [`advance_acknowledged_with_progress`] does.
///
/// # Errors
///
/// As [`rollback_acknowledged_with`].
pub fn rollback_acknowledged_with_progress<M: Medium, T: Transport>(
    store: &mut Keystore<M>,
    client: &MeshClient<T>,
    tag: &Tag,
    master: Option<&Secret<SEED_LEN>>,
    rollback_to: u32,
    cancel: &Cancel<'_>,
    progress: &mut dyn FnMut(Progress),
) -> core::result::Result<Reviewed, Unfinished<Error>> {
    review_asking(store, client, tag, master, rollback_to, Direction::Rollback, cancel, Some(progress), || {
        Err(Unfinished::Cancelled)
    })
}

/// The acknowledgement for the direction asked, built from the named
/// account's divergence.
#[derive(Clone, Copy)]
enum Acknowledged {
    Advance(OperatorAcknowledgement),
    Rollback(RollbackAcknowledgement),
}

impl Acknowledged {
    fn of(divergence: &Divergence, direction: Direction) -> Option<Acknowledged> {
        match direction {
            Direction::Advance => OperatorAcknowledgement::of(divergence).map(Acknowledged::Advance),
            Direction::Rollback => RollbackAcknowledgement::of(divergence).map(Acknowledged::Rollback),
        }
    }

    fn target(&self) -> u32 {
        match self {
            Acknowledged::Advance(a) => a.target().get(),
            Acknowledged::Rollback(a) => a.target().get(),
        }
    }
}

/// The review shared by the public forms of both directions. `to` is the
/// index named; `cancelled` produces the result returned on cancellation and
/// is called only after `cancel` has said stop.
///
/// `clippy::result_large_err` is allowed because the error is the
/// divergence report.
#[allow(clippy::too_many_arguments, clippy::result_large_err)]
fn review_asking<M: Medium, T: Transport, E: From<Error>>(
    store: &mut Keystore<M>,
    client: &MeshClient<T>,
    tag: &Tag,
    master: Option<&Secret<SEED_LEN>>,
    to: u32,
    direction: Direction,
    cancel: &Cancel<'_>,
    mut progress: Option<&mut dyn FnMut(Progress)>,
    cancelled: impl Fn() -> core::result::Result<(), E>,
) -> core::result::Result<Reviewed, E> {
    let tags = store.tags()?;
    let accounts = tags.len();
    let mut reviewed = Reviewed {
        reports: Vec::new(),
        accounts,
        cleared: Vec::new(),
        outcome: Outcome::NotHeld,
    };
    if !tags.contains(tag) {
        return Ok(reviewed);
    }
    let scope = scope_to(Some(to));
    // The accounts `add` stored as new and no command has seen the chain
    // show since; an unreadable mark names none (`Wallet::open` reads it the
    // same way).
    let marked = store.awaiting_marks().unwrap_or_default();
    let mut shown: Vec<Tag> = Vec::new();

    // Reconcile the whole store: the named account under the raised ceiling,
    // every other under the default scope.
    let mut named: Option<core::result::Result<AccountStatus, Divergence>> = None;
    let mut named_awaiting = false;
    let of = u32::try_from(accounts).unwrap_or(u32::MAX);
    // The ceiling needs a store read, so it is computed only when progress
    // is reported.
    let watching = progress.is_some();
    let at = |store: &Keystore<M>, n: usize, t: &Tag, walked: &ScanScope| Progress {
        account: u32::try_from(n).unwrap_or(u32::MAX),
        accounts: of,
        position: 0,
        ceiling: match watching {
            true => walked.reach(store.view(t).ok().flatten().map(|v| v.wots_index)),
            false => 0,
        },
    };
    for (n, t) in tags.iter().enumerate() {
        if cancel.stop() {
            cancelled()?;
        }
        let this = t == tag;
        let walked = if this { &scope } else { &ScanScope::DIAGNOSTIC };
        let here = at(store, n, t, walked);
        if let Some(report) = progress.as_deref_mut() {
            report(here);
        }
        let result = match recon::access_for(store, t, master) {
            Err(d) => Err(d),
            Ok(access) => recon::watched(cancel, progress.as_deref_mut(), here, |cancel| {
                recon::reconcile_account_with(store, client, t, &access, walked, cancel)
            }),
        };
        // An unresolved tag is a divergence, except for an account awaiting
        // balance, which the wallet's constructor would partition as such by
        // the same predicate: it is not diverged and has no report.
        let awaiting = matches!(&result, Err(Divergence::TagUnresolved { .. }))
            && match recon::access_for(store, t, master) {
                Ok(access) => recon::awaiting_balance_candidate(store, t, &access).is_some(),
                Err(_) => false,
            };
        match &result {
            Ok(_) => {
                if marked.contains(t) {
                    shown.push(*t);
                }
            }
            Err(d) => {
                if d.stopped_by_cancel() {
                    cancelled()?;
                }
                if marked.contains(t) && d.chain_showed_the_tag() {
                    shown.push(*t);
                }
                if !awaiting {
                    reviewed.reports.push(d.clone());
                }
            }
        }
        if this {
            named = Some(result);
            named_awaiting = awaiting;
        }
    }
    // A marked account the chain has shown is an ordinary account from here
    // on. Its mark is cleared in one commit once the decision is made: for a
    // decision that moves no index, before it is returned
    // (`with_marks_cleared`); for an advance or a rollback, ahead of the
    // move, once the re-check has matched and the last cancel check has
    // passed (`before_write` below). So a cancelled review writes nothing,
    // and so does one whose re-check fails to match; a failed clearing
    // commit poisons the store, is returned in place of the decision, and
    // leaves every index where it was.
    let divergence = match named {
        Some(Ok(status)) => {
            reviewed.outcome = Outcome::NothingToReconcile(status);
            return with_marks_cleared(store, reviewed, &shown);
        }
        Some(Err(d)) => d,
        // Unreachable: `tags.contains(tag)` was checked above.
        None => return with_marks_cleared(store, reviewed, &shown),
    };

    let refused = |target: Option<u32>| match direction {
        Direction::Advance => Outcome::NoAdvance { target },
        Direction::Rollback => Outcome::NoRollback { target },
    };

    // The named account awaiting balance has no divergence to acknowledge in
    // either direction, so the named refusal is the decision.
    if named_awaiting {
        reviewed.outcome = Outcome::Awaiting;
        return with_marks_cleared(store, reviewed, &shown);
    }

    let Some(ack) = Acknowledged::of(&divergence, direction) else {
        reviewed.outcome = refused(None);
        return with_marks_cleared(store, reviewed, &shown);
    };
    if ack.target() != to {
        reviewed.outcome = refused(Some(ack.target()));
        return with_marks_cleared(store, reviewed, &shown);
    }
    let access = match recon::access_for(store, tag, master) {
        Ok(a) => a,
        // Unreachable in practice: the same call succeeded above.
        Err(d) => {
            reviewed.reports.push(d);
            reviewed.outcome = refused(None);
            return with_marks_cleared(store, reviewed, &shown);
        }
    };
    if cancel.stop() {
        cancelled()?;
    }
    let here = at(store, tags.iter().position(|t| t == tag).unwrap_or(0), tag, &scope);
    if let Some(report) = progress.as_deref_mut() {
        report(here);
    }
    // Cancellation is checked once more after the re-check matches and
    // before the write, since the walk checks only before each position.
    // This extra check is not counted as a walk position. Past it nothing
    // cancels the review, so the shown accounts' marks are cleared there,
    // ahead of the move: a failed clearing leaves the index where it was,
    // and a move that fails after it leaves the account unmarked and
    // diverged, as an unmarked account is.
    let mut cleared: Vec<Tag> = Vec::new();
    let before_write = |store: &mut Keystore<M>| {
        if cancel.stop() {
            return Err(Error::Cancelled);
        }
        if !shown.is_empty() {
            cleared = store.clear_awaiting(&shown)?;
        }
        Ok(())
    };
    let (moved, stopped) = recon::watched(cancel, progress, here, |counted| {
        recon::remembered(counted, |walking| match ack {
            Acknowledged::Advance(ack) => {
                recon::guarded::advance_after_operator_review(store, client, tag, &access, ack, &scope, walking, before_write)
                    .map(|receipt| Outcome::Advanced {
                        index: receipt.index().get(),
                    })
            }
            Acknowledged::Rollback(ack) => {
                recon::guarded::rollback_after_operator_review(store, client, tag, &access, ack, &scope, walking, before_write)
                    .map(|index| Outcome::RolledBack { index: index.get() })
            }
        })
    });
    let outcome = match moved {
        Ok(outcome) => outcome,
        // A cancel during the re-check walk leaves the account unlocated,
        // so the acknowledgement does not match; report it as a cancel.
        // Nothing was written.
        Err(Error::AcknowledgementDoesNotMatch) if stopped => {
            cancelled()?;
            return Err(Error::AcknowledgementDoesNotMatch.into());
        }
        // The check between the re-check's match and the write said stop.
        Err(Error::Cancelled) => {
            cancelled()?;
            return Err(Error::Cancelled.into());
        }
        Err(e) => return Err(e.into()),
    };
    reviewed.outcome = outcome;
    reviewed.cleared = cleared;
    Ok(reviewed)
}

/// A decision that moves no index, returned once the awaiting-balance marks
/// of the accounts in `shown` are cleared in one commit
/// (`Keystore::clear_awaiting`).
///
/// # Errors
///
/// [`Error::AwaitingMarkNotCleared`] when the commit failed; the store is
/// poisoned then.
fn with_marks_cleared<M: Medium, E: From<Error>>(
    store: &mut Keystore<M>,
    mut reviewed: Reviewed,
    shown: &[Tag],
) -> core::result::Result<Reviewed, E> {
    if !shown.is_empty() {
        reviewed.cleared = store.clear_awaiting(shown)?;
    }
    Ok(reviewed)
}
