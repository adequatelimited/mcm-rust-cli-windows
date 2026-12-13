# Changelog

## 3.0.0

Pull request #1 — wallet-scoped metadata, and accounts stored before they are funded — and the changes made on top of it before this release.

### Features

- **Wallet-scoped metadata, keystore format version 5.** `Keystore::set_wallet_meta`, `remove_wallet_meta` and `wallet_meta_value`, and the same three on `Wallet`, keep named values inside the encrypted store: one password protects them, and a copy or backup of the store carries them. A name is printable ASCII, 1 to 255 bytes, namespaced by convention (`app.example.labels`); a value is opaque bytes the library never interprets. The section is written only while it holds a name, and a store that holds one is written as format version 5.
- **Awaiting balance for accounts `add` stores before they are funded.** `tawara add [--account N]`, and `cli::add::add_account` for a library caller, store a derived account as new without asking a node, and put its tag in the store's awaiting-balance mark (`mochimo-crypto.awaiting`, a reserved metadata entry) in the same commit. While the node answers *account not found* for a marked account still at key position 0 with nothing reserved, the wallet holds it as awaiting balance: `Wallet::awaiting_balance()` lists it, `balance` shows its balance as not yet seen, and every acting operation refuses it with `Error::AwaitingBalance`. Once the chain shows the account, `Wallet::open` (so every command that opens the wallet), `status`, `reconcile`, `discover`, `restore` and `import` clear its mark when they see it there, except on the few refusals the specification lists, and it is an ordinary account from then on. `create`, `restore` and `import` mark nothing, so for every other account *account not found* is the divergence it was before.

### Compatibility

- A store without wallet metadata stays format version 4, written byte for byte as earlier builds write it, and every earlier build opens it.
- A store is version 5 only while it holds wallet metadata: a consumer's own entries, or the mark an `add` leaves. A marked account's tag leaves the mark when a command that clears marks sees the account on the chain, and the commit that clears the last of it, with no other entry left, writes version 4 (on Windows it also makes the superseded version-5 slot vacant).
- Earlier builds — Tawara 0.1.0, desktop and mobile, and earlier command-line builds — refuse a version-5 store as an unsupported version, from its version word, before decrypting anything, and change nothing on disk.
- One edge on Windows: earlier builds admit an image of at most 12,779,632 bytes, the image of 65,536 accounts (`112 + 195 × 65,536`), and this build's limit adds the 65,536-byte metadata section. A version-5 image whose records and section pass `195 × 65,536` bytes — 65,200 accounts or more with a full section, and only the full 65,536 accounts with a one-account mark alone — written into the second slot file is taken by such a build for a torn write, and it opens the previous version-3 or version-4 image instead, for one commit's span: this build's next commit, unless it shortens the image, moves the long image into the first slot, which such a build refuses as too long. A commit by the earlier build in that span writes over the long image and loses only what the raising commit added, an account `add` stored and never signed from, or wallet metadata.
- Texts that change for every store, metadata or not, include these three, and the Fixes below list the pages and refusals reworded beside them: the unsupported-version refusal says this build reads versions 3, 4 and 5 and writes version 4, or 5 while the store holds wallet metadata; the `balance` and `status` line for a reservation carried over from version 3 adds that the store is re-sealed as version 5 once it holds wallet metadata; and the image-length refusal names the larger maximum, 12,845,168 bytes in place of 12,779,632.
- This build reads versions 3, 4 and 5, a version-5 image with no section included, which the first version-5 builds wrote for every store; its next commit writes version 4.
- A seed phrase recovers the same accounts in every build.
- A command whose write raises a store's version says so on its page, and a page that reports clearing the mark's last entry says when the store is now version 4.

### Breaking changes to the library API

`Error` and the command-line enums are not `#[non_exhaustive]`, so each of these breaks a caller that matches them exhaustively or builds the value.

- `Error` has four new variants: `MetaNameReserved`, `AwaitingBalance`, `AwaitingMarkFull { marked }` and `AwaitingMarkNotCleared { cause }`.
- `keystore::RESERVED_META_PREFIX` (`mochimo-crypto.`) is new. `set_wallet_meta` and `remove_wallet_meta` refuse a name under it with `MetaNameReserved`; `wallet_meta_value` reads one.
- `Keystore::upgraded_from()` is `Some` only when a commit wrote a higher version than the one the handle opened; at 2.0.0 it was `Some` for any change. `Keystore::format_version()` is new: the version on disk now, which moves both ways. `upgraded_from()` compares with the version opened for the handle's whole life, so a long-lived handle that lowers the store and raises it again reports no crossing for the second raise; a consumer that holds one handle across writes compares `format_version()` before and after each write.
- The wallet constructors write. `Wallet::open`, `open_with`, `open_with_progress`, `open_or_return`, `open_or_return_with` and `open_or_return_with_progress` make one commit, only when the store holds an awaiting-balance mark and the chain shows a marked account, taking its tag out of the mark; at 2.0.0 opening wrote nothing. That commit can lower the store's version, from 5 to 4 when the mark was its only metadata. When it fails, the open is refused with a `StartupRefusal` whose report for each shown account is `Divergence::CannotReconcile` carrying `AwaitingMarkNotCleared`, even when other accounts reconciled, and the store the `open_or_return*` forms hand back is poisoned: the caller drops it and opens the store again from disk.
- `cli::outcome::Upgraded` is `Option<Upgrade>`, with the new `Upgrade { from, to }`; at 2.0.0 it was `Option<u16>`. `cli::outcome::Lowered`, `Option<Lowering { from, to }>`, is new.
- The wallet partitions its accounts in three: `Wallet::awaiting_balance()` beside `accounts()` and `diverged()`, with `is_awaiting_balance()` and `wallet::AwaitingBalance`. `accounts()` and `diverged()` together no longer cover every stored account, so a caller that lists both lists the third too; and `Wallet::open` returns `Ok` for a store whose only accounts are awaiting balance, which 2.0.0 refused.
- `cli::reconcile::status` and `cli::reconcile::Status` are new. `cli::reconcile::Outcome` has the new variant `Awaiting`, and `cli::reconcile::Reviewed` the new field `cleared`.
- `cli::restore::Restored` has the new field `cleared`.
- `cli::args::Command` has the new variant `Add { account }`. `cli::add` is a new module: `add_account`, `add_derived`, `next_account_index`, `Added` and `Stored`.
- `cli::outcome::Outcome` has the new variants `Added { added, upgraded, defaulted }` and `StatusAwaiting { tag, address }`. `Balance` has the new field `awaiting`; `Status` and `StatusDiverged` have `cleared` and `lowered`; `Restored` has `cleared` and `lowered`; `Imported` and `ExtensionImported` have `cleared`, `upgraded` and `lowered`; `Reconciled` has `lowered`; `Discovered` has `cleared` and `lowered`; `ValidatorSent` and `StakingSent` have `upgraded`.
- `keystore::AccountView` has the new field `account_index`. `Account::account_index()` and `Keystore::highest_account_index()` are new.

### For a consumer built on pull request #1's head

Builds from the pull request's own head, `58b0715`, also call themselves 2.0.0. Beside everything above, these change for them:

- Those builds inferred awaiting balance from an account's shape; this release holds only a marked account as awaiting. An account those builds' `add` stored carries no mark, and neither does a new wallet's account 0, so each is refused on *account not found*, with its report, until the chain shows it, and it cannot be marked afterwards: `add_derived` answers `AlreadyStored` for it and the marking write is insert-only. Funding the account ends the refusals.
- `cli::add::add_account` now marks the account it stores, in the same commit, so on a store without metadata it writes version 5 until the chain shows the account and a command clears the mark.
- `cli::outcome::Outcome::Added` is the struct variant `Added { added, upgraded, defaulted }`; at that head it was the tuple `Added(add::Added)`.
- `cli::add::next_account_index`, past `u32::MAX`, refuses with a range error whose `what` is `the next account index, one past the highest stored; name an index with --account` and whose `got` is 4,294,967,296, the successor that does not exist; at that head they were `account index` and 4,294,967,295.

### The metadata budget

- The 65,536-byte cap covers the whole section: its two-byte count word and every entry, the library's own included. An entry costs `1 + name length + 2 + value length` bytes.
- The awaiting-balance mark is one entry, under the 23-byte name `mochimo-crypto.awaiting`, whose value is 20 bytes per marked account: `26 + 20 × n` bytes for `n` marked accounts. The first marked account costs 46 bytes, 48 with the count word in a store with no other entry, and each further one 20.
- A consumer that sizes one value to the whole budget, `65,536 − 2 − 1 − name length − 2` bytes, is refused with a range error naming `wallet meta section` while a mark exists, and `add` is refused with `AwaitingMarkFull` while a consumer's values leave no room for the mark's next 20 bytes (46 for its first). Both refusals write nothing. A mark leaves the budget when it is cleared, once the chain shows its account. With no account marked, `AwaitingMarkFull` names the route that needs no mark: `address --account N` for the address to fund, then `restore --account N`.

### Fixes

- `cargo deny` passes again: serde, serde_core and serde_derive move from the yanked 1.0.229 to 1.0.230.
- A commit no longer re-seals a version-4 store as version 5 when it holds no metadata: the version word follows the metadata.
- On Windows, the commit that takes a store from version 5 back to 4 makes the superseded version-5 slot vacant, so a build that reads version 4 and not 5 opens the store again.
- `upgraded_from()` and the upgrade note report only a raised version and name the version written; `create` and a lowered version are no longer reported as crossings.
- A funded account at key position 0 answered *account not found* is refused with its report again, instead of shown as awaiting with a zero balance; only an account `add` marked can be awaiting, and the position-0 refusal tests are restored.
- Awaiting pages say only what the wallet knows: stored as new on this install and not shown by the chain since, beside the other readings of *account not found*; the balance is shown as not yet seen, never as a figure.
- `create`, `restore`, `discover`, the help and the refusals name `restore --account N` for an account that may have been used or funded, and `add --account N` only for one never used anywhere.
- Every acting verb refuses an awaiting account by name before its own checks, and each library gate on an awaiting account is tested.
- `add` warns for an index past the range `discover` searches by default, and refuses a default index past `u32::MAX`.
- Every command whose commit can raise a store's version names the crossing on its page: both forms of `import`, and the validator and staking verbs, beside `add`, `restore`, `send`, `settle` and `reconcile`.
- Tests cover metadata surviving every kind of commit, the account cap's count check, crashes and torn writes across the commits that raise and lower the version, and the refusal of a version-3 or version-4 image with bytes after its records.
- Wallet metadata names and values, and the section a commit builds, are overwritten in memory when they are replaced, removed or dropped, and the metadata's `Debug` prints neither.
- The specification and the format's docs say what the parser reads beyond one image per state: a metadata section declaring no entry, entries out of order, and a name given twice.
- They also say what a stolen file's length and version word show: the account count, and with metadata the section's size beside it.
- Version wording in the format's docs and comments names every version a rule covers.
- README, the `create` page and the specification describe the exit-3 refusal pages, the commands that need a node, and what an older build says of a version-5 store as they are.
- The testdata README gives the metadata capture's section as 73 bytes.
- The comment on the `windows-sys` dependency says this crate is the only dependent of version 0.61 in the lockfile.
- README and the specification state what a first sighting at key position 0 rests on — a ledger that keeps emptied tags, and an honest node serving the chain the store is used against — and that a store is used against one chain only.
- The metadata writes' docs say a failed write poisons the session as any failed commit does.
- `reconcile` clears the marks of the accounts the chain showed ahead of its advance or rollback, once its last cancel check has passed, so a failed clearing moves no index and no page leaves out a move that was written.
- The docs name the commands that clear a mark and the refusals that return before clearing, and the pages name what clears one: the next `balance`, or `status` for that account, once the chain shows it.
- An import refused because its clearing commit failed no longer says nothing was written to the store.
- The clearing failure's text says that nothing else was written and no index moved, since the clearing comes before every other write a command makes; and it names the step on Windows after which the mark is already cleared, when running the command again clears nothing more and carries out the rest of the command, `reconcile`'s move included.
- `add` on a version-3 store says the clearing leaves it at version 4, not 3, and which builds never open it again; a clearing page says the store is now version 4, never version 4 again.
- The help's command list says `discover` adds nothing, as its closing paragraph and README do.
- `AwaitingMarkFull` with no account marked names the route that needs no mark instead of funding one.
- Tests cover `status` on no answer and on a sighting at another position, a marked account past position 0, a marked account in sync beside the one `reconcile` moves, an unexplained reservation on a marked account, the restore cancel walk's count, and `reconcile`'s clearing and move interrupted at every step.
- The crate is version 3.0.0, and this changelog is new.

## Before 3.0.0

Versions before 3.0.0 have no changelog.
