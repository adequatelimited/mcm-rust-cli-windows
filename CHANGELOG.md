# Changelog

## 3.0.0

Pull request #1 — wallet-scoped metadata, and accounts stored before they are funded — and the changes made on top of it before this release.

### Features

- **Wallet-scoped metadata, keystore format version 5.** `Keystore::set_wallet_meta`, `remove_wallet_meta` and `wallet_meta_value`, and the same three on `Wallet`, keep named values inside the encrypted store: one password protects them, and a copy or backup of the store carries them. A name is printable ASCII, 1 to 255 bytes, namespaced by convention (`app.example.labels`); a value is opaque bytes the library never interprets. The section is written only while it holds a name, and a store that holds one is written as format version 5.
- **Awaiting balance for accounts `add` stores before they are funded.** `tawara add [--account N]`, and `cli::add::add_account` for a library caller, store a derived account as new without asking a node, and put its tag in the store's awaiting-balance mark (`mochimo-crypto.awaiting`, a reserved metadata entry) in the same commit. While the node answers *account not found* for a marked account still at key position 0 with nothing reserved, the wallet holds it as awaiting balance: `Wallet::awaiting_balance()` lists it, `balance` shows its balance as not yet seen, and every acting operation refuses it with `Error::AwaitingBalance`. Once the chain shows the account, `Wallet::open` (so every command that opens the wallet), `status`, `reconcile`, `discover`, `restore` and `import` clear its mark when they see it there, except on the few refusals the specification lists, and it is an ordinary account from then on. `create`, `restore` and `import` mark nothing, so for every other account *account not found* is the divergence it was before.

### Compatibility

- A store without wallet metadata stays format version 4, written byte for byte as earlier builds write it, and every earlier build opens it.
- A store is version 5 only while it holds wallet metadata: a consumer's own entries, or the mark an `add` leaves. The mark clears at the first sighting of each marked account, and the commit that clears the last of it, with no other entry left, writes version 4 again (on Windows it also makes the superseded version-5 slot vacant).
- Earlier builds — Tawara 0.1.0, desktop and mobile, and earlier command-line builds — refuse a version-5 store as an unsupported version, from its version word, before decrypting anything, and change nothing on disk.
- This build reads versions 3, 4 and 5, a version-5 image with no section included, which the first version-5 builds wrote for every store; its next commit writes version 4.
- A seed phrase recovers the same accounts in every build.
- A command whose write raises a store's version says so on its page, and a page that reports clearing the mark's last entry says when the store is version 4 again.

### Breaking changes to the library API

`Error` and the command-line enums are not `#[non_exhaustive]`, so each of these breaks a caller that matches them exhaustively or builds the value.

- `Error` has four new variants: `MetaNameReserved`, `AwaitingBalance`, `AwaitingMarkFull { marked }` and `AwaitingMarkNotCleared { cause }`.
- `keystore::RESERVED_META_PREFIX` (`mochimo-crypto.`) is new. `set_wallet_meta` and `remove_wallet_meta` refuse a name under it with `MetaNameReserved`; `wallet_meta_value` reads one.
- `Keystore::upgraded_from()` is `Some` only when a commit wrote a higher version than the one the handle opened; at 2.0.0 it was `Some` for any change. `Keystore::format_version()` is new: the version on disk now, which moves both ways.
- `cli::outcome::Upgraded` is `Option<Upgrade>`, with the new `Upgrade { from, to }`; at 2.0.0 it was `Option<u16>`. `cli::outcome::Lowered`, `Option<Lowering { from, to }>`, is new.
- The wallet partitions its accounts in three: `Wallet::awaiting_balance()` beside `accounts()` and `diverged()`, with `is_awaiting_balance()` and `wallet::AwaitingBalance`. `accounts()` and `diverged()` together no longer cover every stored account, so a caller that lists both lists the third too; and `Wallet::open` returns `Ok` for a store whose only accounts are awaiting balance, which 2.0.0 refused.
- `cli::reconcile::status` and `cli::reconcile::Status` are new. `cli::reconcile::Outcome` has the new variant `Awaiting`, and `cli::reconcile::Reviewed` the new field `cleared`.
- `cli::restore::Restored` has the new field `cleared`.
- `cli::args::Command` has the new variant `Add { account }`. `cli::add` is a new module: `add_account`, `add_derived`, `next_account_index`, `Added` and `Stored`.
- `cli::outcome::Outcome` has the new variants `Added { added, upgraded, defaulted }` and `StatusAwaiting { tag, address }`. `Balance` has the new field `awaiting`; `Status` and `StatusDiverged` have `cleared` and `lowered`; `Restored` has `cleared` and `lowered`; `Imported` and `ExtensionImported` have `cleared`, `upgraded` and `lowered`; `Reconciled` has `lowered`; `Discovered` has `cleared` and `lowered`; `ValidatorSent` and `StakingSent` have `upgraded`.
- `keystore::AccountView` has the new field `account_index`. `Account::account_index()` and `Keystore::highest_account_index()` are new.

### The metadata budget

- The 65,536-byte cap covers the whole section: its two-byte count word and every entry, the library's own included. An entry costs `1 + name length + 2 + value length` bytes.
- The awaiting-balance mark is one entry, under the 23-byte name `mochimo-crypto.awaiting`, whose value is 20 bytes per marked account: `26 + 20 × n` bytes for `n` marked accounts. The first marked account costs 46 bytes, 48 with the count word in a store with no other entry, and each further one 20.
- A consumer that sizes one value to the whole budget, `65,536 − 2 − 1 − name length − 2` bytes, is refused with a range error naming `wallet meta section` while a mark exists, and `add` is refused with `AwaitingMarkFull` while a consumer's values leave no room for the mark's next 20 bytes (46 for its first). Both refusals write nothing. A mark leaves the budget when the chain shows its account.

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
- The crate is version 3.0.0, and this changelog is new.

## Before 3.0.0

Versions before 3.0.0 have no changelog.
