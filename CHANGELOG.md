# Changelog

## 0.6.3 - 2026-12-14

- Refuse more special-purpose IPv6 addresses when resolving a direct HTTPS
  mirror origin: the IETF protocol assignments block `2001::/23` (Teredo,
  benchmarking `2001:2::/48` and others), 6to4 `2002::/16` and the
  documentation prefix `3fff::/20` (RFC 9637). No schema or public API change.

## 0.6.2 - 2026-12-10

- Describe an uploaded Android package (`application/vnd.android.package-archive`)
  as `<sha256>.apk` in its blob descriptor instead of `<sha256>.bin`. zsp
  compares the descriptor URL with the one it expects and refused the upload.
  Serving is unchanged: any suffix after the hash still resolves, so URLs
  issued as `.bin` keep working. No schema or public API change.
- Move `serde_json` to 1.0.157 in the lockfile for RUSTSEC-2026-0659, -0649
  and -0650.

## 0.6.1 - 2026-11-17

- Serve owner-declared HTML, XML and `+xml` types (including SVG and XHTML)
  as opaque attachments, and add `nosniff` to every successful blob response.
  File extensions cannot override this policy. Stored bytes, MIME declarations,
  hashes, descriptors, HEAD and byte ranges remain compatible; passive owner
  media retains its MIME type for playback. No schema or public API change.

## 0.6.0 - 2026-11-10

- Move to `rusqlite` 0.41.1 and its bundled SQLite 3.54 for RUSTSEC-2026-0459.
  SQLite before 3.54.0 can return uninitialised page-cache memory when a
  database is opened together with a `-wal` file whose page size differs.
- `StoreError::Database` carries `rusqlite::Error`, so this release is
  breaking: a consumer that also links `rusqlite` must move to 0.41 in the
  same change, since a build links only one bundled SQLite.
- The minimum supported Rust version is now 1.89, as `rusqlite` 0.41 requires.
- No schema or wire-format change; schema 6 remains in use and existing
  stores open without migration.

## 0.5.3 - 2026-11-05

- Treat a blob whose local file is already missing as removed when reaping
  expired claims, evicting guests or deleting the last claim (#38). Each
  previously returned `MissingBlob`. Reaping runs before every write and
  before each repair pass, so one unclaimed blob with a lost file blocked
  every upload, mirror and repair on the node, and a restart did not clear
  it. The row is now dropped, its size is released and a warning is logged.
- Deleting the last claim on such a blob now succeeds where it returned 404.
  No schema or public API change; schema 6 remains in use.

## 0.5.2 - 2026-11-05

- Restore a missing or wrong-sized local file from a deduplicated upload or
  mirror body instead of answering 200 from the index alone (#20). The body is
  streamed, hash-verified and installed before the claim is recorded, and the
  write returns 201. A verified mirror body is recorded as a repair source,
  while an intact local copy still never certifies an unread remote body. The
  check is presence and size, not a hash; the integrity scan and repair loop
  still own altered bytes. A tombstone written while the body streams wins.
- No schema or public API change; schema 6 remains in use. Only the status of
  a restoring write changes, from 200 to 201.

## 0.5.1 - 2026-11-05

- Restore the joint contract's native `fsl://` mirror path through the
  explicitly supplied `BlobFetcher`. Source validation, scoped authorisation,
  quota reservation, hashing and atomic commit remain in the core; native URLs
  with credentials, ports, queries, fragments or extra path segments are
  refused before fetching. The core never resolves the native URL itself.
- Require rustls 0.23.46 and update locked rustls-webpki 0.103.16,
  webpki-root-certs 1.0.11 and tokio 1.54.1 for RUSTSEC-2026-0346 to 0349,
  0382, 0383 and 0386.
- Since 0.5.0, a mirror request from a valid signer with no owner, friend or
  paid claim returns 403 when open shelter is disabled, where 0.4.x returned
  401. Authentication failures still return 401.
- No schema, wire-format or public API change; schema 6 remains in use.

## 0.5.0 - 2026-10-04

- Add operator-owned paid capacity holds, idempotent activation and renewal;
  refuse overselling through concurrent sales, uploads or quota changes.
- Add a protected paid claim tier with write expiry and recovery grace, while
  preserving deduplicated files claimed by other signers.
- Resolve activated allowances after existing BUD authorisation in uploads,
  preflight and mirrors; include paid claims in signer recovery listings.
- Add `StoreStats.committed_bytes` and migrate existing stores to schema 6.
  Consumers must account for the new public enum variant and statistics field;
  this minor release requires consumer review. Older cores cannot reopen schema 6.
- Require rustls 0.23.45 and update locked faster-hex to 0.10.1 for
  RUSTSEC-2026-0285 and RUSTSEC-2026-0306.
- No checkout endpoint, payment rail or automatic settlement is included.

## 0.4.1 - 2026-09-05

- Serialise concurrent owner-set and friend-grant updates across their
  snapshot and reconcile boundary. A friend update that waited behind an
  owner removal could otherwise restore the stale owner set. A deterministic
  regression reproduced that behaviour in 0.4.0 and now retains both changes.
- No schema, wire-format or public API change; schema 5 remains in use.

## 0.4.0 - 2026-09-05

- Implement shell policy tombstones with atomic claim/source removal, restart
  persistence and refusal of blocked hashes. Only a fresh, verified owner
  upload clears the policy; old reservations and repairs cannot undo it.
- Add optional admission filters, disabled by default. Upload, mirror and
  repair streams stop at a rejected first 4 KiB, after reservation. Store
  commits enforce the same policy. Document the supplied entropy/media
  heuristic's false positives and false negatives.
- Migrate schema 4 to 5 while retaining existing verification evidence, and
  refuse unknown future schemas before cleanup. Downgrading to a core that
  predates tombstones is unsupported.
- Acquire the write permit before taking the runtime owner/grant snapshot,
  so a policy reconciliation cannot be overtaken by a stale write decision.
- Add migration, rollback, in-flight cancellation, owner restoration,
  deduplication and streaming refusal tests. Independent review and physical
  product acceptance remain separate gates.

## 0.3.0 - 2026-09-05

- Implement the agreed owner-set and current-friend-grant listing scopes.
  Keep signature, operation, expiry and server validation, with self-only
  listing for other signed requesters and no unsigned catalogue access.
- Record successful integrity scans as `last_verified` and verified source
  fetches as `verified_at`, refreshing the source after successful repair.
- Fix the deduplicated mirror path recording unread bodies as verified
  sources. Schema 4 preserves all blobs, claims and source URLs but leaves
  old timestamps unknown; these historical sources need explicit verified
  re-admission before automatic repair. No custody promise is inferred.
- Add migration, restart, bad-source, owner revocation, grant replacement and
  hidden-cursor regressions. The bad-source test failed on v0.2.2; all 73 tests
  pass locally on macOS 14.6.1 with Rust 1.94.1.

Shell policy tombstones and admission filters remain unimplemented contract
targets. This release does not close physical or independent-review gates.

## 0.2.2 - 2026-08-30

- Build reqwest with `rustls-no-provider` and install ring as the process
  CryptoProvider in the fetch adapters, so a node carries exactly one TLS
  backend end to end (joint core ledger, finding 15).  A host that installs
  another provider first still wins: install_default is first-come.

## 0.2.0 - 2026-08-30

- Supply the storage quota at runtime through `AppState::set_quota`, applied
  at the same reconcile boundary as the owner set and friend grants, and
  refused with the requested and currently-held byte counts when the pool
  already holds more than the new figure allows for (joint core contract
  0.2 §3, item B13). Shrinking the pool below its low watermark evicts
  guest claims once, immediately, at that boundary.
- Supply the owner set and the friend grants at runtime through
  `AppState::set_owner_keys` and `AppState::set_friend_grants`, applied at a
  reconcile boundary that never lands mid-stream against an in-flight upload
  (joint core contract 0.2 §3).
- Add `FriendGrant::issuer`, so revoking every grant from one issuer is a
  single `set_friend_grants` call.
- Add `AppState::reconcile_now` and `BlossomConfigError::Task`.
- Carry a nullable, advisory `class` on every claim and reservation, set from a
  `class` tag on the authorising event and returned in `/list` descriptors.  It
  never influences the retention tier, eviction or serving (joint core contract
  0.2 §3, §5).  Schema `user_version = 3`: an added column, so every blob and
  claim migrates forward in place.
- Accept a URL-shaped BUD-11 `server` tag, not only a bare domain, and match
  it against a configured accepted name of either shape (joint core contract
  item B12). `rust-nostr`'s `TagStandard::Server` -- and so `stash-rs` --
  mints a full URL; a node configured with a bare name was rejecting a
  genuine token outright.

## 0.1.2 - 2026-08-29

- Accept standard base64 in BUD-11 authorisation, not only url-safe. BUD-01
  specifies standard base64; the decoder now reads both alphabets, padded or
  unpadded, so a spec-compliant client and stash-rs verify while existing
  url-safe clients keep working.

## 0.1.1 - 2026-08-28

- Add a direct public-HTTPS mirror and repair adapter.
- Disable ambient proxies and redirects in direct mode.
- Filter direct DNS results so hostnames cannot resolve to non-public networks.
- Keep Tor and direct HTTPS as shell-selected transports over the same router,
  authorisation and content-addressed store.

## 0.1.0 - 2026-08-27

- Extract the reviewed Wildbloom Node storage and Blossom core.
- Provide an unbound BUD-01/02/04/06/11/12 router.
- Provide atomic content-addressed storage with owner, friend and guest claims.
- Provide transport-neutral mirror and repair through `BlobFetcher`.
- Keep BUD-01 product identity supplied and validated by each shell.
- Publish the joint implemented core contract and explicit non-goals.
