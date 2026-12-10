use crate::{
    auth::{AuthError, AuthPolicy},
    fetch::{BlobFetcher, FetchConfigError, FetchError, FetchRequest, FetchedBlob, TorHttpFetcher},
    store::{
        BlobMetadata, ClaimMetadata, ClaimSpec, DeleteOutcome, RepairCandidate, RetentionTier,
        Store, StoreError, StoreStats, UploadStart,
    },
};
use axum::{
    Json, Router,
    body::Body,
    extract::{Path as AxumPath, Query, State, rejection::JsonRejection},
    http::{
        HeaderMap, HeaderName, HeaderValue, Method, StatusCode,
        header::{
            ACCEPT_RANGES, AUTHORIZATION, CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_LENGTH,
            CONTENT_RANGE, CONTENT_TYPE, ETAG, RANGE,
        },
    },
    response::{IntoResponse, Response},
    routing::{get, put},
};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::SeekFrom,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::{
    fs::{File, OpenOptions},
    io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt},
    sync::{RwLock, Semaphore},
    task::spawn_blocking,
};
use tokio_util::io::ReaderStream;
use tower_http::cors::{Any, CorsLayer};
use url::Url;

static X_SHA_256: HeaderName = HeaderName::from_static("x-sha-256");
static X_CONTENT_LENGTH: HeaderName = HeaderName::from_static("x-content-length");
static X_CONTENT_TYPE: HeaderName = HeaderName::from_static("x-content-type");
static X_REASON: HeaderName = HeaderName::from_static("x-reason");
static X_CONTENT_TYPE_OPTIONS: HeaderName = HeaderName::from_static("x-content-type-options");

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FriendGrant {
    pub pubkey: String,
    pub byte_limit: u64,
    pub expires_at: u64,
    pub grant_id: String,
    /// The public key that issued this grant, when the shell records one.
    ///
    /// The core never reads it for a retention decision: it exists so a shell
    /// can drop every grant from one issuer and re-supply the remainder in a
    /// single [`AppState::set_friend_grants`] call.  When present it must be
    /// 64 lower-case hexadecimal characters, validated like `pubkey`.
    pub issuer: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerMetadata {
    pub name: String,
    pub software: String,
}

impl Default for ServerMetadata {
    fn default() -> Self {
        Self {
            name: "Shelter Kit".into(),
            software: "https://github.com/forgesworn/shelter-kit".into(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct BlossomConfig {
    /// Product identity reported by the BUD-01 server information endpoint.
    pub server_metadata: ServerMetadata,
    pub public_base_url: Url,
    pub accepted_server_names: Vec<String>,
    /// Nostr public keys permitted to upload, mirror and delete blobs.
    pub allowed_pubkeys: Vec<String>,
    /// Operator-issued, expiring byte grants for invited friends.
    pub friend_grants: Vec<FriendGrant>,
    /// Admit unknown signed BUD-04 mirrors as best-effort guest claims.
    /// Direct uploads from unknown keys remain denied.
    pub open_shelter: bool,
    /// Upper bound for simultaneous upload and mirror streams.
    pub max_concurrent_writes: usize,
    /// A loopback `socks5h://` proxy enables BUD-04 mirroring and repair
    /// through Tor.  `None` leaves mirroring disabled unless the shell
    /// supplies another transport through [`AppState::with_fetcher`].
    pub mirror_proxy: Option<Url>,
}

#[derive(Clone)]
pub struct AppState {
    inner: Arc<InnerState>,
}

struct InnerState {
    store: Store,
    server_metadata: ServerMetadata,
    public_base_url: Url,
    accepted_server_names: Vec<String>,
    public_auth: AuthPolicy,
    /// The live owner set and friend grants, replaced whole at a reconcile
    /// boundary.  A request clones the `Arc` once and reads nothing else, so
    /// an in-flight upload keeps the policy it started under.
    policy: RwLock<Arc<Policy>>,
    /// Serialise read/modify/reconcile so one update cannot overwrite another
    /// with an owner or grant set captured before that change completed.
    policy_updates: tokio::sync::Mutex<()>,
    fetcher: Option<Arc<dyn BlobFetcher>>,
    write_slots: Arc<Semaphore>,
    write_slot_count: u32,
}

/// Everything a write decision depends on, versioned as one immutable value.
#[derive(Debug)]
struct Policy {
    owner_pubkeys: BTreeSet<String>,
    friend_grants: BTreeMap<String, FriendGrant>,
    open_shelter: bool,
    trusted_auth: AuthPolicy,
}

#[derive(Debug, thiserror::Error)]
pub enum BlossomConfigError {
    #[error("server metadata requires a bounded name and an HTTPS software URL")]
    InvalidServerMetadata,
    #[error("allowed writer public keys must be 64 lower-case hexadecimal characters")]
    InvalidWriterPubkey,
    #[error("maximum concurrent writes must be greater than zero")]
    InvalidConcurrentWriteLimit,
    #[error(
        "friend grants must use a unique canonical pubkey, a positive byte limit, a valid expiry and a non-empty grant id"
    )]
    InvalidFriendGrant,
    #[error(transparent)]
    Fetcher(#[from] FetchConfigError),
    #[error("a mirror proxy and an explicit fetcher cannot both be configured")]
    ConflictingFetcher,
    #[error("the storage policy reconcile task failed")]
    Task,
    #[error(transparent)]
    Storage(#[from] StoreError),
    #[error("requested quota of {requested} bytes is below the {used} bytes currently held")]
    QuotaBelowUsage { requested: u64, used: u64 },
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct RepairReport {
    pub candidates: u64,
    pub repaired: u64,
    pub unrepaired: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum RepairError {
    #[error("storage repair task failed")]
    Task,
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("storage repair I/O failed: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Serialize)]
struct ServerInfo {
    name: String,
    software: String,
    version: &'static str,
    blossom: [&'static str; 6],
}

#[derive(Debug, Serialize)]
struct HealthResponse {
    status: &'static str,
    storage: StoreStats,
}

#[derive(Debug, Serialize)]
struct BlobDescriptor {
    url: String,
    sha256: String,
    size: u64,
    #[serde(rename = "type")]
    content_type: String,
    uploaded: u64,
    /// The shell's own label for this copy, or `null` for its default.  An
    /// extra field beside BUD-02's; joint core contract 0.2 §5.
    class: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DeleteResponse {
    sha256: String,
    blob_deleted: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MirrorRequest {
    url: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListQuery {
    cursor: Option<String>,
    limit: Option<usize>,
}

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    message: &'static str,
    range_size: Option<u64>,
}

#[derive(Debug, Serialize)]
struct ErrorBody {
    error: &'static str,
}

impl Policy {
    /// Validates an owner set and a friend-grant set together and derives the
    /// authorisation policy from them.  Construction and every runtime
    /// re-supply go through here, so both raise exactly the same errors.
    fn build(
        owner_keys: Vec<String>,
        grants: Vec<FriendGrant>,
        open_shelter: bool,
        accepted_server_names: &[String],
    ) -> Result<Self, BlossomConfigError> {
        if owner_keys.iter().any(|pubkey| !is_canonical_hash(pubkey)) {
            return Err(BlossomConfigError::InvalidWriterPubkey);
        }
        let owner_pubkeys = owner_keys.into_iter().collect::<BTreeSet<_>>();
        let mut friend_grants = BTreeMap::new();
        for grant in grants {
            if !is_canonical_hash(&grant.pubkey)
                || grant.byte_limit == 0
                || grant.expires_at > i64::MAX as u64
                || grant.grant_id.is_empty()
                || grant.grant_id.len() > 255
                || grant
                    .issuer
                    .as_deref()
                    .is_some_and(|issuer| !is_canonical_hash(issuer))
                || owner_pubkeys.contains(&grant.pubkey)
                || friend_grants.insert(grant.pubkey.clone(), grant).is_some()
            {
                return Err(BlossomConfigError::InvalidFriendGrant);
            }
        }
        let trusted_pubkeys = owner_pubkeys
            .iter()
            .cloned()
            .chain(friend_grants.keys().cloned())
            .collect::<Vec<_>>();
        let trusted_auth =
            AuthPolicy::new(accepted_server_names.to_vec()).with_allowed_pubkeys(trusted_pubkeys);
        Ok(Self {
            owner_pubkeys,
            friend_grants,
            open_shelter,
            trusted_auth,
        })
    }

    /// The `(signer, grant_id)` pairs the store reconciles friend claims
    /// against.  A grant that has left the set demotes its claims.
    fn active_friend_grants(&self) -> BTreeSet<(String, String)> {
        self.friend_grants
            .values()
            .map(|grant| (grant.pubkey.clone(), grant.grant_id.clone()))
            .collect()
    }

    fn trusted_claim(
        &self,
        signer_pubkey: &str,
        declared_type: &str,
        class: Option<String>,
        now: u64,
    ) -> Result<ClaimSpec, ApiError> {
        if self.owner_pubkeys.contains(signer_pubkey) {
            return Ok(ClaimSpec {
                signer_pubkey: signer_pubkey.to_owned(),
                retention_tier: RetentionTier::Owner,
                declared_type: declared_type.to_owned(),
                grant_id: None,
                claim_expires_at: None,
                byte_limit: None,
                class,
            });
        }
        let grant = self
            .friend_grants
            .get(signer_pubkey)
            .ok_or_else(|| ApiError::forbidden("the signing public key has no storage grant"))?;
        if grant.expires_at <= now {
            return Err(ApiError::forbidden("the friend storage grant has expired"));
        }
        Ok(ClaimSpec {
            signer_pubkey: signer_pubkey.to_owned(),
            retention_tier: RetentionTier::Friend,
            declared_type: declared_type.to_owned(),
            grant_id: Some(grant.grant_id.clone()),
            claim_expires_at: Some(grant.expires_at),
            byte_limit: Some(grant.byte_limit),
            class,
        })
    }

    fn guest_claim(
        &self,
        signer_pubkey: &str,
        declared_type: &str,
        class: Option<String>,
    ) -> Result<ClaimSpec, ApiError> {
        if !self.open_shelter {
            return Err(ApiError::forbidden("open shelter is disabled"));
        }
        Ok(ClaimSpec {
            signer_pubkey: signer_pubkey.to_owned(),
            retention_tier: RetentionTier::Guest,
            declared_type: declared_type.to_owned(),
            grant_id: None,
            claim_expires_at: None,
            byte_limit: None,
            class,
        })
    }
}

impl AppState {
    /// Builds the default node: BUD-04 mirroring and repair travel through
    /// Tor when `config.mirror_proxy` is set and are disabled otherwise.
    pub fn new(store: Store, config: BlossomConfig) -> Result<Self, BlossomConfigError> {
        let fetcher = match config.mirror_proxy.clone() {
            Some(proxy) => Some(Arc::new(TorHttpFetcher::new(proxy)?) as Arc<dyn BlobFetcher>),
            None => None,
        };
        Self::build(store, config, fetcher)
    }

    /// Runs the same router and store over an explicit transport adapter.
    ///
    /// A node has exactly one fetch path, chosen by its shell, so
    /// `config.mirror_proxy` must be `None` here.  The fetcher only carries
    /// bytes: authorisation, hashing, quota and retention stay in this core.
    pub fn with_fetcher(
        store: Store,
        config: BlossomConfig,
        fetcher: Arc<dyn BlobFetcher>,
    ) -> Result<Self, BlossomConfigError> {
        if config.mirror_proxy.is_some() {
            return Err(BlossomConfigError::ConflictingFetcher);
        }
        Self::build(store, config, Some(fetcher))
    }

    fn build(
        store: Store,
        config: BlossomConfig,
        fetcher: Option<Arc<dyn BlobFetcher>>,
    ) -> Result<Self, BlossomConfigError> {
        if !valid_server_metadata(&config.server_metadata) {
            return Err(BlossomConfigError::InvalidServerMetadata);
        }
        if config.max_concurrent_writes == 0 {
            return Err(BlossomConfigError::InvalidConcurrentWriteLimit);
        }
        // The reconcile boundary acquires every permit at once, which the
        // semaphore counts as a `u32`.
        let write_slot_count = u32::try_from(config.max_concurrent_writes)
            .map_err(|_| BlossomConfigError::InvalidConcurrentWriteLimit)?;
        let policy = Policy::build(
            config.allowed_pubkeys,
            config.friend_grants,
            config.open_shelter,
            &config.accepted_server_names,
        )?;
        let demoted =
            store.reconcile_claim_policy(&policy.owner_pubkeys, &policy.active_friend_grants())?;
        if demoted > 0 {
            tracing::warn!(demoted, "demoted claims no longer covered by node policy");
        }
        let public_auth =
            AuthPolicy::new(config.accepted_server_names.clone()).with_public_writes(true);
        Ok(Self {
            inner: Arc::new(InnerState {
                store,
                server_metadata: config.server_metadata,
                public_base_url: config.public_base_url,
                accepted_server_names: config.accepted_server_names,
                public_auth,
                policy: RwLock::new(Arc::new(policy)),
                policy_updates: tokio::sync::Mutex::new(()),
                fetcher,
                write_slots: Arc::new(Semaphore::new(config.max_concurrent_writes)),
                write_slot_count,
            }),
        })
    }

    /// The policy a request reads for its whole lifetime.
    ///
    /// Writers take their snapshot while holding a write permit. A reconcile
    /// boundary must acquire every permit before changing this policy, and
    /// never holds a policy lock while waiting for permits.
    async fn policy(&self) -> Arc<Policy> {
        self.inner.policy.read().await.clone()
    }

    /// Re-supplies the owner set; contract 0.2 §3 B2.
    ///
    /// The new set is validated against the live friend grants first — a key
    /// cannot be an owner and hold a grant at once, exactly as at construction
    /// — so a refusal leaves the running node untouched.  It then takes effect
    /// at the next reconcile boundary, never mid-stream.
    pub async fn set_owner_keys(&self, keys: Vec<String>) -> Result<(), BlossomConfigError> {
        let _update = self.inner.policy_updates.lock().await;
        let current = self.policy().await;
        let next = Policy::build(
            keys,
            current.friend_grants.values().cloned().collect(),
            current.open_shelter,
            &self.inner.accepted_server_names,
        )?;
        self.apply_at_reconcile_boundary(Some(Arc::new(next)), None)
            .await
    }

    /// Re-supplies the friend-grant set; contract 0.2 §3 B2 and B3.
    ///
    /// The set is authoritative: a grant that is absent from `grants` is
    /// revoked and its claims are demoted to `guest` at this boundary.  That
    /// is how a shell revokes every grant from one issuer — it re-supplies the
    /// set without them.
    pub async fn set_friend_grants(
        &self,
        grants: Vec<FriendGrant>,
    ) -> Result<(), BlossomConfigError> {
        let _update = self.inner.policy_updates.lock().await;
        let current = self.policy().await;
        let next = Policy::build(
            current.owner_pubkeys.iter().cloned().collect(),
            grants,
            current.open_shelter,
            &self.inner.accepted_server_names,
        )?;
        self.apply_at_reconcile_boundary(Some(Arc::new(next)), None)
            .await
    }

    /// Crosses a reconcile boundary without changing the policy: claims whose
    /// grant has expired since the last boundary are demoted.
    pub async fn reconcile_now(&self) -> Result<(), BlossomConfigError> {
        self.apply_at_reconcile_boundary(None, None).await
    }

    /// Apply a trusted shell decision after all in-flight writes finish.
    /// No public route accepts tombstones or imports another node's policy.
    pub async fn write_tombstone(
        &self,
        tombstone: crate::Tombstone,
    ) -> Result<(), BlossomConfigError> {
        let _permits = self
            .inner
            .write_slots
            .clone()
            .acquire_many_owned(self.inner.write_slot_count)
            .await
            .map_err(|_| BlossomConfigError::Task)?;
        let store = self.inner.store.clone();
        spawn_blocking(move || store.write_tombstone(&tombstone))
            .await
            .map_err(|_| BlossomConfigError::Task)??;
        Ok(())
    }

    /// Re-supplies the storage quota; contract 0.2 §3 B13.
    ///
    /// Applied at the same reconcile boundary as [`AppState::set_owner_keys`]
    /// and [`AppState::set_friend_grants`] — every write permit held, so no
    /// upload or mirror is in flight and none can start until this returns.
    /// An in-flight write already holds its reservation under the quota that
    /// was live when it began; this never re-judges it.
    ///
    /// Refused, and the running node left untouched, when the store
    /// currently holds more than `bytes` — stored blobs plus in-flight
    /// reservations, exactly as [`crate::store::StoreStats`] counts them —
    /// or when `bytes` fails the same bound [`crate::store::StoreConfig`]
    /// does at construction (at least 2 bytes, at most `i64::MAX`).
    ///
    /// On success, if shrinking the pool has put its free space below the
    /// low watermark, guest claims are evicted once, immediately, at this
    /// same boundary — so a smaller quota reclaims guest space at once
    /// rather than waiting for the next write to trigger it.
    pub async fn set_quota(&self, bytes: u64) -> Result<(), BlossomConfigError> {
        self.apply_at_reconcile_boundary(None, Some(bytes)).await
    }

    /// The reconcile boundary of contract 0.2 §3, as one primitive.
    ///
    /// Acquiring *every* write permit is both halves of the contract sentence
    /// at once: no upload or mirror is in flight, because each holds a permit
    /// for its whole stream, and none can start, because released permits are
    /// handed to this waiter before any new `try_acquire_owned` can barge.
    /// The swap and the store reconciliation then happen with no writer to
    /// race, and the permits are released together at the end.
    ///
    /// Repair is deliberately outside the boundary: it replaces bytes for a
    /// blob that already exists and never creates or re-tiers a claim.
    async fn apply_at_reconcile_boundary(
        &self,
        pending_policy: Option<Arc<Policy>>,
        pending_quota: Option<u64>,
    ) -> Result<(), BlossomConfigError> {
        let _write_permits = self
            .inner
            .write_slots
            .clone()
            .acquire_many_owned(self.inner.write_slot_count)
            .await
            .expect("the write semaphore is private and never closed");
        if let Some(pending) = pending_policy {
            *self.inner.policy.write().await = pending;
        }
        if let Some(bytes) = pending_quota {
            let store = self.inner.store.clone();
            spawn_blocking(move || store.set_quota_bytes(bytes))
                .await
                .map_err(|_| BlossomConfigError::Task)?
                .map_err(|error| match error {
                    StoreError::QuotaBelowUsage { requested, used } => {
                        BlossomConfigError::QuotaBelowUsage { requested, used }
                    }
                    other => BlossomConfigError::from(other),
                })?;
        }
        let policy = self.policy().await;
        let store = self.inner.store.clone();
        let owner_pubkeys = policy.owner_pubkeys.clone();
        let active_friend_grants = policy.active_friend_grants();
        let demoted = spawn_blocking(move || {
            store.reconcile_claim_policy(&owner_pubkeys, &active_friend_grants)
        })
        .await
        .map_err(|_| BlossomConfigError::Task)??;
        if demoted > 0 {
            tracing::warn!(demoted, "demoted claims no longer covered by node policy");
        }
        if pending_quota.is_some() {
            let store = self.inner.store.clone();
            let freed = spawn_blocking(move || store.evict_to_watermark())
                .await
                .map_err(|_| BlossomConfigError::Task)??;
            if freed > 0 {
                tracing::info!(freed, "evicted guest storage after a quota reduction");
            }
        }
        Ok(())
    }

    pub fn store(&self) -> &Store {
        &self.inner.store
    }

    /// Whether this node has any transport for BUD-04 mirroring and repair.
    pub fn can_fetch(&self) -> bool {
        self.inner.fetcher.is_some()
    }

    pub async fn repair_once(&self) -> Result<RepairReport, RepairError> {
        let store = self.inner.store.clone();
        let candidates = spawn_blocking(move || store.repair_candidates())
            .await
            .map_err(|_| RepairError::Task)??;
        let mut report = RepairReport {
            candidates: u64::try_from(candidates.len()).map_err(|_| StoreError::IntegerRange)?,
            repaired: 0,
            unrepaired: Vec::new(),
        };
        let Some(fetcher) = self.inner.fetcher.as_ref() else {
            report
                .unrepaired
                .extend(candidates.into_iter().map(|candidate| candidate.sha256));
            return Ok(report);
        };
        for candidate in candidates {
            let mut repaired = false;
            for source in &candidate.sources {
                if try_repair_candidate(self, fetcher.as_ref(), &candidate, source).await? {
                    repaired = true;
                    report.repaired = report
                        .repaired
                        .checked_add(1)
                        .ok_or(StoreError::IntegerRange)?;
                    break;
                }
            }
            if !repaired {
                report.unrepaired.push(candidate.sha256);
            }
        }
        Ok(report)
    }
}

async fn try_repair_candidate(
    state: &AppState,
    fetcher: &dyn BlobFetcher,
    candidate: &RepairCandidate,
    source: &str,
) -> Result<bool, RepairError> {
    let Ok(source_url) = Url::parse(source) else {
        return Ok(false);
    };
    // Contract item B14: repair dispatches by lane, exactly as fetching does
    // (0.2 T6).  The http/https lane keeps its full safety validation; any
    // other scheme -- fsl:// today, another lane tomorrow -- is the
    // registered fetcher's to answer, and a fetcher that does not speak it
    // returns UnsupportedSource, which reads as skip-this-source below.  The
    // one caller-side check for a lane source is that it names this blob.
    let names_hash = match source_url.scheme() {
        "http" | "https" => mirror_hash_from_url(&source_url) == Some(candidate.sha256.as_str()),
        _ => lane_hash_from_url(&source_url) == Some(candidate.sha256.as_str()),
    };
    if !names_hash {
        return Ok(false);
    }
    let request = FetchRequest {
        source: source_url,
        sha256: candidate.sha256.clone(),
        expected_size: Some(candidate.size),
    };
    let fetched = match fetcher.fetch(request).await {
        Ok(fetched) if fetched.size == candidate.size => fetched,
        Ok(fetched) => {
            tracing::debug!(declared = fetched.size, expected = candidate.size, hash = %candidate.sha256, "repair source declared the wrong size");
            return Ok(false);
        }
        Err(error) => {
            tracing::debug!(reason = %error, hash = %candidate.sha256, "repair source could not be used");
            return Ok(false);
        }
    };
    let FetchedBlob { path, mut body, .. } = fetched;
    let store = state.inner.store.clone();
    let hash = candidate.sha256.clone();
    let repair = spawn_blocking(move || store.begin_repair(&hash))
        .await
        .map_err(|_| RepairError::Task)??;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(repair.temp_path()).await?;
    let stream = &mut body;
    let mut hasher = Sha256::new();
    let mut received = 0_u64;
    let mut admission = state.inner.store.admission_check(repair.expected_size());
    if admission.push(&[]).is_err() {
        return Ok(false);
    }
    while let Some(chunk) = stream.next().await {
        let Ok(chunk) = chunk else {
            return Ok(false);
        };
        let chunk_len = match u64::try_from(chunk.len()) {
            Ok(length) => length,
            Err(_) => return Ok(false),
        };
        let Some(total) = received.checked_add(chunk_len) else {
            return Ok(false);
        };
        received = total;
        if received > repair.expected_size() {
            return Ok(false);
        }
        if admission.push(&chunk).is_err() {
            return Ok(false);
        }
        hasher.update(&chunk);
        file.write_all(&chunk).await?;
    }
    if received != repair.expected_size() {
        return Ok(false);
    }
    file.flush().await?;
    file.sync_all().await?;
    drop(file);
    let actual_hash = hex::encode(hasher.finalize());
    if actual_hash != candidate.sha256 {
        return Ok(false);
    }
    spawn_blocking(move || repair.commit(&actual_hash, received))
        .await
        .map_err(|_| RepairError::Task)??;
    let store = state.inner.store.clone();
    let hash = candidate.sha256.clone();
    let source = source.to_owned();
    spawn_blocking(move || store.record_repair_source(&hash, &source))
        .await
        .map_err(|_| RepairError::Task)??;
    tracing::info!(hash = %candidate.sha256, %path, "repaired blob from a verified source");
    Ok(true)
}

pub fn router(state: AppState) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([
            Method::GET,
            Method::HEAD,
            Method::PUT,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([
            AUTHORIZATION,
            CONTENT_TYPE,
            CONTENT_LENGTH,
            X_SHA_256.clone(),
            X_CONTENT_LENGTH.clone(),
            X_CONTENT_TYPE.clone(),
        ])
        .expose_headers([
            CONTENT_LENGTH,
            CONTENT_RANGE,
            CONTENT_TYPE,
            ETAG,
            ACCEPT_RANGES,
            CONTENT_DISPOSITION,
            X_CONTENT_TYPE_OPTIONS.clone(),
            X_REASON.clone(),
        ]);

    Router::new()
        .route("/", get(server_info))
        .route("/healthz", get(health))
        .route("/upload", put(upload).head(upload_preflight))
        .route("/mirror", put(mirror))
        .route("/list/{pubkey}", get(list_blobs))
        .route("/{blob}", get(get_blob).head(head_blob).delete(delete_blob))
        .layer(cors)
        .with_state(state)
}

async fn server_info(State(state): State<AppState>) -> Json<ServerInfo> {
    Json(ServerInfo {
        name: state.inner.server_metadata.name.clone(),
        software: state.inner.server_metadata.software.clone(),
        version: env!("CARGO_PKG_VERSION"),
        blossom: ["BUD-01", "BUD-02", "BUD-04", "BUD-06", "BUD-11", "BUD-12"],
    })
}

fn valid_server_metadata(metadata: &ServerMetadata) -> bool {
    if metadata.name.is_empty()
        || metadata.name.len() > 128
        || metadata.name.chars().any(char::is_control)
        || metadata.software.len() > 2048
    {
        return false;
    }
    let Ok(software) = Url::parse(&metadata.software) else {
        return false;
    };
    software.scheme() == "https"
        && software.host_str().is_some()
        && software.username().is_empty()
        && software.password().is_none()
        && software.query().is_none()
        && software.fragment().is_none()
}

async fn health(State(state): State<AppState>) -> Result<Json<HealthResponse>, ApiError> {
    let store = state.inner.store.clone();
    let storage = spawn_blocking(move || store.stats())
        .await
        .map_err(|_| ApiError::internal())?
        .map_err(ApiError::from_store)?;
    Ok(Json(HealthResponse {
        status: "ok",
        storage,
    }))
}

async fn upload_claim(
    state: &AppState,
    policy: &Policy,
    authorization: Option<&str>,
    hash: &str,
    content_type: &str,
    allow_guest: bool,
) -> Result<(crate::auth::VerifiedUpload, ClaimSpec), ApiError> {
    let now = unix_time();
    let verified = match policy.trusted_auth.verify_upload(authorization, hash, now) {
        Ok(verified) => verified,
        Err(AuthError::PubkeyNotAllowed) => state
            .inner
            .public_auth
            .verify_upload(authorization, hash, now)
            .map_err(ApiError::from_auth)?,
        Err(error) => return Err(ApiError::from_auth(error)),
    };
    if policy.owner_pubkeys.contains(&verified.owner_pubkey) {
        let claim = policy.trusted_claim(
            &verified.owner_pubkey,
            content_type,
            verified.class.clone(),
            now,
        )?;
        return Ok((verified, claim));
    }
    let store = state.inner.store.clone();
    let signer = verified.owner_pubkey.clone();
    let declared_type = content_type.to_owned();
    let class = verified.class.clone();
    let paid = spawn_blocking(move || store.paid_claim(&signer, &declared_type, class))
        .await
        .map_err(|_| ApiError::internal())?
        .map_err(ApiError::from_store)?;
    let claim = if let Some(claim) = paid {
        claim
    } else if allow_guest && !policy.friend_grants.contains_key(&verified.owner_pubkey) {
        policy.guest_claim(&verified.owner_pubkey, content_type, verified.class.clone())?
    } else {
        if !policy.friend_grants.contains_key(&verified.owner_pubkey) {
            return Err(ApiError::from_auth(AuthError::PubkeyNotAllowed));
        }
        policy.trusted_claim(
            &verified.owner_pubkey,
            content_type,
            verified.class.clone(),
            now,
        )?
    };
    Ok((verified, claim))
}

async fn upload(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, ApiError> {
    let _write_permit = state
        .inner
        .write_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::too_many_requests())?;
    // Take the snapshot while holding a permit, so reconciliation cannot overtake it.
    let policy = state.policy().await;
    let expected_hash = header_str(&headers, &X_SHA_256, "missing X-SHA-256 header")?;
    if !is_canonical_hash(expected_hash) {
        return Err(ApiError::bad_request("invalid X-SHA-256 header"));
    }
    let expected_hash = expected_hash.to_owned();
    let expected_size = header_str(&headers, &CONTENT_LENGTH, "missing Content-Length header")?
        .parse::<u64>()
        .map_err(|_| ApiError::bad_request("invalid Content-Length header"))?;
    let content_type = headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.is_empty() && value.len() <= 255)
        .unwrap_or("application/octet-stream")
        .to_owned();
    let authorization = headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok());
    let (_, claim) = upload_claim(
        &state,
        &policy,
        authorization,
        &expected_hash,
        &content_type,
        false,
    )
    .await?;
    // The store normalises the class the same way the event parser does, so
    // the descriptor reports exactly what was recorded.
    let claim_class = claim.class.clone();

    let store = state.inner.store.clone();
    let begin_hash = expected_hash.clone();
    let started =
        spawn_blocking(move || store.begin_claimed_upload(&begin_hash, expected_size, claim))
            .await
            .map_err(|_| ApiError::internal())?
            .map_err(ApiError::from_store)?;

    match started {
        UploadStart::Existing(metadata) => {
            let descriptor = descriptor(&state, metadata, claim_class);
            Ok((StatusCode::OK, Json(descriptor)).into_response())
        }
        UploadStart::Reserved(reservation) => {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                options.mode(0o600);
            }
            let mut file = options
                .open(reservation.temp_path())
                .await
                .map_err(|_| ApiError::internal())?;
            let mut stream = body.into_data_stream();
            let mut hasher = Sha256::new();
            let mut received = 0_u64;
            let mut admission = state
                .inner
                .store
                .admission_check(reservation.expected_size());
            admission.push(&[]).map_err(ApiError::from_store)?;

            while let Some(chunk) = stream.next().await {
                let chunk = chunk.map_err(|_| ApiError::bad_request("upload stream failed"))?;
                let chunk_len =
                    u64::try_from(chunk.len()).map_err(|_| ApiError::payload_too_large())?;
                received = received
                    .checked_add(chunk_len)
                    .ok_or_else(ApiError::payload_too_large)?;
                if received > reservation.expected_size() {
                    return Err(ApiError::bad_request("body exceeds Content-Length"));
                }
                admission.push(&chunk).map_err(ApiError::from_store)?;
                hasher.update(&chunk);
                file.write_all(&chunk)
                    .await
                    .map_err(|_| ApiError::internal())?;
            }
            if received != reservation.expected_size() {
                return Err(ApiError::bad_request("body does not match Content-Length"));
            }
            file.flush().await.map_err(|_| ApiError::internal())?;
            file.sync_all().await.map_err(|_| ApiError::internal())?;
            drop(file);

            let actual_hash = hex::encode(hasher.finalize());
            let metadata = spawn_blocking(move || reservation.commit(&actual_hash, received))
                .await
                .map_err(|_| ApiError::internal())?
                .map_err(ApiError::from_store)?;
            let descriptor = descriptor(&state, metadata, claim_class);
            Ok((StatusCode::CREATED, Json(descriptor)).into_response())
        }
    }
}

async fn upload_preflight(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let policy = state.policy().await;
    let expected_hash = header_str(&headers, &X_SHA_256, "missing X-SHA-256 header")?;
    if !is_canonical_hash(expected_hash) {
        return Err(ApiError::bad_request("invalid X-SHA-256 header"));
    }
    let expected_size = headers
        .get(&X_CONTENT_LENGTH)
        .ok_or_else(|| ApiError::length_required("missing X-Content-Length header"))?
        .to_str()
        .map_err(|_| ApiError::bad_request("invalid X-Content-Length header"))?
        .parse::<u64>()
        .map_err(|_| ApiError::bad_request("invalid X-Content-Length header"))?;
    let content_type = header_str(&headers, &X_CONTENT_TYPE, "missing X-Content-Type header")?;
    if content_type.is_empty() || content_type.len() > 255 {
        return Err(ApiError::bad_request("invalid X-Content-Type header"));
    }
    let authorization = headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok());
    let (_, claim) = upload_claim(
        &state,
        &policy,
        authorization,
        expected_hash,
        content_type,
        false,
    )
    .await?;
    let store = state.inner.store.clone();
    let expected_hash = expected_hash.to_owned();
    spawn_blocking(move || store.check_claimed_upload(&expected_hash, expected_size, &claim))
        .await
        .map_err(|_| ApiError::internal())?
        .map_err(ApiError::from_store)?;
    Response::builder()
        .status(StatusCode::OK)
        .body(Body::empty())
        .map_err(|_| ApiError::internal())
}

async fn mirror(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<MirrorRequest>, JsonRejection>,
) -> Result<Response, ApiError> {
    let _write_permit = state
        .inner
        .write_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::too_many_requests())?;
    // Take the snapshot while holding a permit, so reconciliation cannot overtake it.
    let policy = state.policy().await;
    let fetcher = state
        .inner
        .fetcher
        .as_ref()
        .ok_or_else(|| ApiError::forbidden("mirroring is disabled"))?;
    let Json(payload) = payload.map_err(|_| ApiError::bad_request("invalid mirror request"))?;
    if payload.url.len() > 2048 {
        return Err(ApiError::bad_request("mirror URL is too long"));
    }
    let source =
        Url::parse(&payload.url).map_err(|_| ApiError::bad_request("invalid mirror URL"))?;
    let expected_hash = mirror_source_hash(&source)
        .ok_or_else(|| ApiError::forbidden("mirror source is not permitted"))?
        .to_owned();
    let source_url = source.to_string();
    let authorization = headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok());
    let (verified, mut claim) = upload_claim(
        &state,
        &policy,
        authorization,
        &expected_hash,
        "application/octet-stream",
        true,
    )
    .await?;

    let check_store = state.inner.store.clone();
    let check_hash = expected_hash.clone();
    if spawn_blocking(move || check_store.tombstone(&check_hash))
        .await
        .map_err(|_| ApiError::internal())?
        .map_err(ApiError::from_store)?
        .is_some()
    {
        return Err(ApiError::from_store(StoreError::Tombstoned));
    }

    let fetched = fetcher
        .fetch(FetchRequest {
            source,
            sha256: expected_hash.clone(),
            expected_size: None,
        })
        .await
        .map_err(ApiError::from_fetch)?;
    let FetchedBlob {
        path,
        size: expected_size,
        content_type,
        mut body,
    } = fetched;
    let content_type = content_type
        .as_deref()
        .filter(|value| !value.is_empty() && value.len() <= 255)
        .unwrap_or("application/octet-stream")
        .to_owned();
    claim.declared_type = content_type;
    let claim_class = claim.class.clone();

    let store = state.inner.store.clone();
    let begin_hash = expected_hash.clone();
    let _verified = verified;
    let started =
        spawn_blocking(move || store.begin_claimed_mirror(&begin_hash, expected_size, claim))
            .await
            .map_err(|_| ApiError::internal())?
            .map_err(ApiError::from_store)?;

    match started {
        UploadStart::Existing(metadata) => {
            // Local verified bytes do not establish what this remote body
            // contains. Dropping it must not create or refresh source evidence.
            let descriptor = descriptor(&state, metadata, claim_class);
            Ok((StatusCode::OK, Json(descriptor)).into_response())
        }
        UploadStart::Reserved(reservation) => {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            options.mode(0o600);
            let mut file = options
                .open(reservation.temp_path())
                .await
                .map_err(|_| ApiError::internal())?;
            let stream = &mut body;
            let mut hasher = Sha256::new();
            let mut received = 0_u64;
            let mut admission = state
                .inner
                .store
                .admission_check(reservation.expected_size());
            admission.push(&[]).map_err(ApiError::from_store)?;

            while let Some(chunk) = stream.next().await {
                let chunk = chunk
                    .map_err(|error| ApiError::bad_gateway(error, "mirror origin stream failed"))?;
                let chunk_len =
                    u64::try_from(chunk.len()).map_err(|_| ApiError::payload_too_large())?;
                received = received
                    .checked_add(chunk_len)
                    .ok_or_else(ApiError::payload_too_large)?;
                if received > reservation.expected_size() {
                    return Err(ApiError::bad_gateway_message(
                        "mirror origin exceeded Content-Length",
                    ));
                }
                admission.push(&chunk).map_err(ApiError::from_store)?;
                hasher.update(&chunk);
                file.write_all(&chunk)
                    .await
                    .map_err(|_| ApiError::internal())?;
            }
            if received != reservation.expected_size() {
                return Err(ApiError::bad_gateway_message(
                    "mirror origin did not match Content-Length",
                ));
            }
            file.flush().await.map_err(|_| ApiError::internal())?;
            file.sync_all().await.map_err(|_| ApiError::internal())?;
            drop(file);

            let actual_hash = hex::encode(hasher.finalize());
            if actual_hash != expected_hash {
                return Err(ApiError::conflict("mirror origin returned the wrong blob"));
            }
            let metadata = spawn_blocking(move || reservation.commit(&actual_hash, received))
                .await
                .map_err(|_| ApiError::internal())?
                .map_err(ApiError::from_store)?;
            record_repair_source(&state, &metadata.sha256, &source_url).await?;
            tracing::info!(hash = %metadata.sha256, %path, "mirrored blob from a verified source");
            let descriptor = descriptor(&state, metadata, claim_class);
            Ok((StatusCode::CREATED, Json(descriptor)).into_response())
        }
    }
}

async fn record_repair_source(
    state: &AppState,
    hash: &str,
    source_url: &str,
) -> Result<(), ApiError> {
    let store = state.inner.store.clone();
    let hash = hash.to_owned();
    let source_url = source_url.to_owned();
    spawn_blocking(move || store.record_repair_source(&hash, &source_url))
        .await
        .map_err(|_| ApiError::internal())?
        .map_err(ApiError::from_store)
}

async fn get_blob(
    State(state): State<AppState>,
    AxumPath(blob): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    serve_blob(state, blob, headers, false).await
}

async fn list_blobs(
    State(state): State<AppState>,
    AxumPath(pubkey): AxumPath<String>,
    Query(query): Query<ListQuery>,
    headers: HeaderMap,
) -> Result<Json<Vec<BlobDescriptor>>, ApiError> {
    if !is_canonical_hash(&pubkey) {
        return Err(ApiError::bad_request("invalid listing public key"));
    }
    let authorization = headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok());
    let now = unix_time();
    let verified = state
        .inner
        .public_auth
        .verify_list_identity(authorization, now)
        .map_err(ApiError::from_auth)?;
    // Hold the policy read guard through the database read, so a completed
    // reconcile cannot leave this request using an obsolete owner/grant set.
    let policy = state.inner.policy.read().await;
    let requester = &verified.owner_pubkey;
    let owner_scope =
        policy.owner_pubkeys.contains(requester) && policy.owner_pubkeys.contains(&pubkey);
    if requester != &pubkey && !owner_scope {
        return Err(ApiError::from_auth(AuthError::WrongPubkey));
    }
    let grant_id = policy
        .friend_grants
        .get(requester)
        .filter(|grant| grant.expires_at > now)
        .map(|grant| grant.grant_id.clone());
    let limit = query.limit.unwrap_or(50);
    let cursor = query.cursor;
    let store = state.inner.store.clone();
    let list_pubkey = pubkey;
    let claims = spawn_blocking(move || match grant_id {
        Some(grant_id) => {
            store.list_claims_for_grant(&list_pubkey, &grant_id, cursor.as_deref(), limit)
        }
        None => store.list_claims(&list_pubkey, cursor.as_deref(), limit),
    })
    .await
    .map_err(|_| ApiError::internal())?
    .map_err(ApiError::from_store)?;
    drop(policy);
    Ok(Json(
        claims
            .into_iter()
            .map(|claim| descriptor_for_claim(&state, claim))
            .collect(),
    ))
}

async fn head_blob(
    State(state): State<AppState>,
    AxumPath(blob): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    serve_blob(state, blob, headers, true).await
}

async fn delete_blob(
    State(state): State<AppState>,
    AxumPath(blob): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<DeleteResponse>, ApiError> {
    let hash = hash_from_path(&blob)
        .ok_or_else(|| ApiError::not_found("blob not found"))?
        .to_owned();
    let authorization = headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok());
    let verified = state
        .inner
        .public_auth
        .verify_delete(authorization, &hash, unix_time())
        .map_err(ApiError::from_auth)?;
    let store = state.inner.store.clone();
    let delete_hash = hash.clone();
    let outcome = spawn_blocking(move || store.delete_claim(&delete_hash, &verified.owner_pubkey))
        .await
        .map_err(|_| ApiError::internal())?
        .map_err(ApiError::from_store)?;
    Ok(Json(DeleteResponse {
        sha256: hash,
        blob_deleted: outcome == DeleteOutcome::BlobDeleted,
    }))
}

async fn serve_blob(
    state: AppState,
    blob: String,
    headers: HeaderMap,
    head_only: bool,
) -> Result<Response, ApiError> {
    let hash = hash_from_path(&blob).ok_or_else(|| ApiError::not_found("blob not found"))?;
    let store = state.inner.store.clone();
    let lookup_hash = hash.to_owned();
    let metadata = spawn_blocking(move || store.get(&lookup_hash))
        .await
        .map_err(|_| ApiError::internal())?
        .map_err(ApiError::from_store)?
        .ok_or_else(|| ApiError::not_found("blob not found"))?;

    let range = match headers.get(RANGE) {
        Some(value) => Some(
            parse_range(
                value
                    .to_str()
                    .map_err(|_| ApiError::range_not_satisfiable(metadata.size))?,
                metadata.size,
            )
            .ok_or_else(|| ApiError::range_not_satisfiable(metadata.size))?,
        ),
        None => None,
    };
    let (start, end, status) = range
        .map(|(start, end)| (start, end, StatusCode::PARTIAL_CONTENT))
        .unwrap_or_else(|| (0, metadata.size.saturating_sub(1), StatusCode::OK));
    let response_size = if metadata.size == 0 {
        0
    } else {
        end.saturating_sub(start).saturating_add(1)
    };

    let body = if head_only || response_size == 0 {
        Body::empty()
    } else {
        let mut file = File::open(state.inner.store.blob_path(hash))
            .await
            .map_err(|_| ApiError::internal())?;
        file.seek(SeekFrom::Start(start))
            .await
            .map_err(|_| ApiError::internal())?;
        Body::from_stream(ReaderStream::new(file.take(response_size)))
    };

    // Even an owner's declaration must not turn the storage origin into an
    // executable document host. Keep the recorded declaration for descriptors.
    let opaque = metadata.opaque || active_document_type(&metadata.content_type);
    let content_type = if opaque {
        "application/octet-stream"
    } else {
        &metadata.content_type
    };
    let mut response = Response::builder()
        .status(status)
        .header(CONTENT_TYPE, content_type)
        .header(&X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(CONTENT_LENGTH, response_size)
        .header(ACCEPT_RANGES, "bytes")
        .header(CACHE_CONTROL, "public, max-age=31536000, immutable")
        .header(ETAG, format!("\"{}\"", metadata.sha256));
    if opaque {
        response = response.header(
            CONTENT_DISPOSITION,
            format!("attachment; filename=\"{}.bin\"", metadata.sha256),
        );
    }
    if status == StatusCode::PARTIAL_CONTENT {
        response = response.header(
            CONTENT_RANGE,
            format!("bytes {start}-{end}/{}", metadata.size),
        );
    }
    response.body(body).map_err(|_| ApiError::internal())
}

fn active_document_type(content_type: &str) -> bool {
    let essence = content_type.split(';').next().unwrap_or_default().trim();
    let essence = essence.to_ascii_lowercase();
    matches!(
        essence.as_str(),
        "text/html" | "text/xml" | "application/xml"
    ) || essence.ends_with("+xml")
}

/// The blob hash a non-HTTP lane source names: the last path segment before
/// any extension, when it is exactly 64 lower-case hex characters.  This is
/// the `fsl://<node>/<sha256>[.<ext>]` shape and the generic rule for any
/// future lane; everything else about the source is the lane fetcher's to
/// validate (contract item B14).
fn lane_hash_from_url(url: &Url) -> Option<&str> {
    let segment = url.path_segments()?.next_back()?;
    let hash = segment.split('.').next()?;
    (hash.len() == 64
        && hash
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')))
    .then_some(hash)
}

/// T6 permits an explicitly configured native adapter for `fsl` mirrors as
/// well as repairs. Keep HTTP's existing network policy intact. The adapter
/// validates the native node identity, card, destination and network consent;
/// the router still verifies authorisation and every returned byte.
fn mirror_source_hash(url: &Url) -> Option<&str> {
    if url.scheme() != "fsl" {
        return mirror_hash_from_url(url);
    }
    if url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path().strip_prefix('/')?.contains('/')
    {
        return None;
    }
    lane_hash_from_url(url)
}

fn mirror_hash_from_url(url: &Url) -> Option<&str> {
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    let host = url.host_str()?;
    let onion = host.ends_with(".onion");
    if (!onion && url.scheme() != "https") || !is_safe_mirror_host(host, onion) {
        return None;
    }
    let blob = url.path_segments()?.next_back()?;
    hash_from_path(blob)
}

fn is_safe_mirror_host(host: &str, onion: bool) -> bool {
    if host.parse::<std::net::IpAddr>().is_ok() || !host.contains('.') {
        return false;
    }
    let labels = host.split('.').collect::<Vec<_>>();
    if onion && (labels.len() != 2 || labels[0].len() != 56) {
        return false;
    }
    labels.iter().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
            && label
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            && label
                .as_bytes()
                .last()
                .is_some_and(u8::is_ascii_alphanumeric)
    })
}

fn descriptor(state: &AppState, metadata: BlobMetadata, class: Option<String>) -> BlobDescriptor {
    let extension = extension_for(&metadata.content_type);
    let url = format!(
        "{}/{}.{}",
        state.inner.public_base_url.as_str().trim_end_matches('/'),
        metadata.sha256,
        extension
    );
    BlobDescriptor {
        url,
        sha256: metadata.sha256,
        size: metadata.size,
        content_type: metadata.content_type,
        uploaded: metadata.uploaded,
        class,
    }
}

fn descriptor_for_claim(state: &AppState, claim: ClaimMetadata) -> BlobDescriptor {
    let extension = extension_for(&claim.content_type);
    let url = format!(
        "{}/{}.{}",
        state.inner.public_base_url.as_str().trim_end_matches('/'),
        claim.sha256,
        extension
    );
    BlobDescriptor {
        url,
        sha256: claim.sha256,
        size: claim.size,
        content_type: claim.content_type,
        uploaded: claim.uploaded,
        class: claim.class,
    }
}

fn hash_from_path(path: &str) -> Option<&str> {
    let (hash, suffix) = if path.len() == 64 {
        (path, None)
    } else {
        let (hash, suffix) = path.split_once('.')?;
        (hash, Some(suffix))
    };
    if suffix.is_some_and(str::is_empty) || !is_canonical_hash(hash) {
        return None;
    }
    Some(hash)
}

fn is_canonical_hash(hash: &str) -> bool {
    hash.len() == 64
        && hash.bytes().all(|byte| byte.is_ascii_hexdigit())
        && !hash.bytes().any(|byte| byte.is_ascii_uppercase())
}

fn parse_range(value: &str, size: u64) -> Option<(u64, u64)> {
    if size == 0 || !value.starts_with("bytes=") || value.contains(',') {
        return None;
    }
    let (start, end) = value.strip_prefix("bytes=")?.split_once('-')?;
    if start.is_empty() {
        let suffix = end.parse::<u64>().ok()?;
        if suffix == 0 {
            return None;
        }
        let suffix = suffix.min(size);
        return Some((size - suffix, size - 1));
    }
    let start = start.parse::<u64>().ok()?;
    if start >= size {
        return None;
    }
    let end = if end.is_empty() {
        size - 1
    } else {
        end.parse::<u64>().ok()?.min(size - 1)
    };
    (start <= end).then_some((start, end))
}

fn extension_for(content_type: &str) -> &'static str {
    match content_type.split(';').next().unwrap_or_default().trim() {
        "image/jpeg" => "jpg",
        "image/png" => "png",
        "image/gif" => "gif",
        "image/webp" => "webp",
        "image/avif" => "avif",
        "audio/mpeg" => "mp3",
        "audio/ogg" => "ogg",
        "audio/wav" => "wav",
        "video/mp4" => "mp4",
        "video/webm" => "webm",
        "application/json" => "json",
        "text/markdown" => "md",
        "text/plain" => "txt",
        "application/vnd.android.package-archive" => "apk",
        _ => "bin",
    }
}

fn header_str<'a>(
    headers: &'a HeaderMap,
    name: &HeaderName,
    missing_message: &'static str,
) -> Result<&'a str, ApiError> {
    headers
        .get(name)
        .ok_or_else(|| ApiError::bad_request(missing_message))?
        .to_str()
        .map_err(|_| ApiError::bad_request(missing_message))
}

fn unix_time() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

impl ApiError {
    fn bad_request(message: &'static str) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message,
            range_size: None,
        }
    }

    fn not_found(message: &'static str) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            message,
            range_size: None,
        }
    }

    fn length_required(message: &'static str) -> Self {
        Self {
            status: StatusCode::LENGTH_REQUIRED,
            message,
            range_size: None,
        }
    }

    fn forbidden(message: &'static str) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            message,
            range_size: None,
        }
    }

    fn conflict(message: &'static str) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            message,
            range_size: None,
        }
    }

    fn payload_too_large() -> Self {
        Self {
            status: StatusCode::PAYLOAD_TOO_LARGE,
            message: "upload is too large",
            range_size: None,
        }
    }

    fn too_many_requests() -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            message: "too many concurrent writes",
            range_size: None,
        }
    }

    fn range_not_satisfiable(size: u64) -> Self {
        tracing::debug!(size, "rejected invalid byte range");
        Self {
            status: StatusCode::RANGE_NOT_SATISFIABLE,
            message: "range not satisfiable",
            range_size: Some(size),
        }
    }

    fn internal() -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: "internal storage error",
            range_size: None,
        }
    }

    fn bad_gateway(error: impl std::fmt::Display, message: &'static str) -> Self {
        tracing::warn!(reason = %error, "failed to fetch Blossom mirror origin");
        Self::bad_gateway_message(message)
    }

    fn from_fetch(error: FetchError) -> Self {
        match error {
            FetchError::UnusableStatus(status) => {
                tracing::debug!(status, "Blossom mirror origin returned an unusable status");
                Self::bad_gateway_message("mirror origin returned an unusable response")
            }
            FetchError::MissingLength => {
                Self::bad_gateway_message("mirror origin omitted Content-Length")
            }
            FetchError::Unreachable(_) => {
                Self::bad_gateway(error, "mirror origin could not be reached")
            }
            FetchError::Stream(_) => Self::bad_gateway(error, "mirror origin stream failed"),
            FetchError::UnsupportedSource => Self::bad_gateway(
                error,
                "mirror source is not supported by the configured transport",
            ),
        }
    }

    fn bad_gateway_message(message: &'static str) -> Self {
        Self {
            status: StatusCode::BAD_GATEWAY,
            message,
            range_size: None,
        }
    }

    fn from_auth(error: AuthError) -> Self {
        tracing::debug!(reason = %error, "rejected Blossom authorisation");
        Self {
            status: StatusCode::UNAUTHORIZED,
            message: "invalid Blossom authorisation",
            range_size: None,
        }
    }

    fn from_store(error: StoreError) -> Self {
        match error {
            StoreError::Tombstoned => Self::forbidden("the shell has tombstoned this hash"),
            StoreError::AdmissionRejected => {
                Self::forbidden("the admission filter rejected this write")
            }
            StoreError::BlobTooLarge { .. } => Self::payload_too_large(),
            StoreError::QuotaExceeded => Self {
                status: StatusCode::INSUFFICIENT_STORAGE,
                message: "storage quota is full",
                range_size: None,
            },
            StoreError::PaidAllowanceUnavailable => Self {
                status: StatusCode::INSUFFICIENT_STORAGE,
                message: "paid storage allowance is full or expired",
                range_size: None,
            },
            StoreError::FriendLimitExceeded => Self {
                status: StatusCode::INSUFFICIENT_STORAGE,
                message: "friend storage grant is full or expired",
                range_size: None,
            },
            StoreError::InvalidCursor | StoreError::InvalidListLimit => {
                Self::bad_request("invalid listing pagination")
            }
            StoreError::InvalidHash | StoreError::LengthMismatch | StoreError::HashMismatch => {
                Self::bad_request("upload does not match its declared metadata")
            }
            StoreError::MissingBlob => Self::not_found("blob not found"),
            StoreError::NotClaimant => {
                Self::forbidden("the signing public key does not claim this blob")
            }
            error => {
                tracing::error!(reason = %error, "Blossom storage operation failed");
                Self::internal()
            }
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut response = (
            self.status,
            Json(ErrorBody {
                error: self.message,
            }),
        )
            .into_response();
        if let Some(size) = self.range_size
            && let Ok(value) = HeaderValue::from_str(&format!("bytes */{size}"))
        {
            response.headers_mut().insert(CONTENT_RANGE, value);
        }
        if let Ok(reason) = HeaderValue::from_str(self.message) {
            response.headers_mut().insert(X_REASON.clone(), reason);
        }
        response
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fetch::FetchPath;
    use axum::http::Request;
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use bytes::Bytes;
    use futures_util::future::BoxFuture;
    use http_body_util::BodyExt;
    use nostr::prelude::{EventBuilder, FinalizeEvent, Keys, Kind, Tag, Timestamp};
    use std::sync::Mutex;
    use tower::ServiceExt;

    #[test]
    fn descriptor_extension_covers_android_packages() {
        // Publishers such as zsp compare the descriptor URL with
        // `<server>/<sha256>.<ext>`, so an APK described as `.bin` is refused
        // as a URL mismatch.
        assert_eq!(
            extension_for("application/vnd.android.package-archive"),
            "apk"
        );
        assert_eq!(extension_for("image/png; charset=binary"), "png");
        assert_eq!(extension_for("application/octet-stream"), "bin");
    }

    fn upload_authorization(hash: &str, created_at: u64) -> String {
        operation_authorization(hash, created_at, "upload")
    }

    fn operation_authorization(hash: &str, created_at: u64, operation: &str) -> String {
        operation_authorization_for(1, Some(hash), created_at, operation)
    }

    fn operation_authorization_for(
        secret: u64,
        hash: Option<&str>,
        created_at: u64,
        operation: &str,
    ) -> String {
        classed_authorization(secret, hash, created_at, operation, &[])
    }

    fn classed_authorization(
        secret: u64,
        hash: Option<&str>,
        created_at: u64,
        operation: &str,
        classes: &[&str],
    ) -> String {
        let keys = Keys::parse(&format!("{secret:064x}")).unwrap();
        let mut tags = vec![
            Tag::parse(["t", operation]).unwrap(),
            Tag::parse(["server", "node.example"]).unwrap(),
        ];
        if let Some(hash) = hash {
            tags.push(Tag::parse(["x", hash]).unwrap());
        }
        for class in classes {
            tags.push(Tag::parse(["class", class]).unwrap());
        }
        tags.push(Tag::parse(["expiration", &(created_at + 120).to_string()]).unwrap());
        let event = EventBuilder::new(Kind::Custom(24_242), format!("Authorise {operation}"))
            .tags(tags)
            .custom_created_at(Timestamp::from(created_at))
            .finalize(&keys)
            .unwrap();
        format!(
            "Nostr {}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&event).unwrap())
        )
    }

    fn pubkey_for(secret: u64) -> String {
        Keys::parse(&format!("{secret:064x}"))
            .unwrap()
            .public_key()
            .to_hex()
    }

    #[test]
    fn parses_single_byte_ranges() {
        assert_eq!(parse_range("bytes=0-4", 10), Some((0, 4)));
        assert_eq!(parse_range("bytes=5-", 10), Some((5, 9)));
        assert_eq!(parse_range("bytes=-3", 10), Some((7, 9)));
        assert_eq!(parse_range("bytes=9-20", 10), Some((9, 9)));
        assert_eq!(parse_range("bytes=10-", 10), None);
        assert_eq!(parse_range("bytes=1-2,4-5", 10), None);
    }

    #[test]
    fn accepts_hashes_with_optional_extensions() {
        let hash = "a".repeat(64);
        assert_eq!(hash_from_path(&hash), Some(hash.as_str()));
        assert_eq!(hash_from_path(&format!("{hash}.webp")), Some(hash.as_str()));
        assert_eq!(hash_from_path(&format!("{hash}.")), None);
        assert_eq!(hash_from_path(&"A".repeat(64)), None);
    }

    #[test]
    fn mirror_policy_accepts_hash_addressed_onions_and_public_https() {
        let hash = "a".repeat(64);
        let onion = Url::parse(&format!("http://{}.onion/{hash}.bin", "b".repeat(56))).unwrap();
        assert_eq!(mirror_hash_from_url(&onion), Some(hash.as_str()));
        let public = Url::parse(&format!("https://blossom.example/{hash}.bin")).unwrap();
        assert_eq!(mirror_hash_from_url(&public), Some(hash.as_str()));
        assert!(
            mirror_hash_from_url(
                &Url::parse(&format!("http://blossom.example/{hash}.bin")).unwrap()
            )
            .is_none()
        );
        assert!(mirror_hash_from_url(&Url::parse("http://127.0.0.1/private").unwrap()).is_none());
        assert!(
            mirror_hash_from_url(
                &Url::parse(&format!(
                    "http://{}.onion/{hash}.bin?swap=1",
                    "b".repeat(56)
                ))
                .unwrap()
            )
            .is_none()
        );
        assert!(
            mirror_hash_from_url(
                &Url::parse(&format!("http://user@{}.onion/{hash}.bin", "b".repeat(56))).unwrap()
            )
            .is_none()
        );
    }

    #[tokio::test]
    async fn paid_signer_uses_bud_auth_and_recovers_claims_without_an_owner_grant() {
        let directory = tempfile::tempdir().unwrap();
        let store = open_store(&directory);
        let now = unix_time();
        let sale = crate::PaidSale {
            order_id: "paid-order".into(),
            signer_pubkey: pubkey_for(2),
            capacity_bytes: 16,
            duration_seconds: 3600,
            grace_seconds: 600,
            hold_expires_at: now + 300,
            renews: None,
        };
        store.reserve_paid_sale(&sale).unwrap();
        let state = AppState::new(store.clone(), test_config()).unwrap();
        let app = router(state.clone());
        // A quote, without settled activation, grants no upload authority.
        assert_eq!(
            app.clone()
                .oneshot(upload_request(2, b"paid", now))
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        store.activate_paid_sale("paid-order").unwrap();
        assert_eq!(
            app.clone()
                .oneshot(upload_request(3, b"paid", now))
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            app.clone()
                .oneshot(upload_request(2, b"paid", now - 3600))
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        let hash = hex::encode(Sha256::digest(b"paid"));
        let preflight = Request::builder()
            .method(Method::HEAD)
            .uri("/upload")
            .header(&X_CONTENT_TYPE, "text/plain")
            .header(&X_CONTENT_LENGTH, 4)
            .header(&X_SHA_256, &hash)
            .header(
                AUTHORIZATION,
                operation_authorization_for(2, Some(&hash), now, "upload"),
            )
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.clone().oneshot(preflight).await.unwrap().status(),
            StatusCode::OK
        );
        assert_eq!(
            app.clone()
                .oneshot(upload_request(2, b"paid", now))
                .await
                .unwrap()
                .status(),
            StatusCode::CREATED
        );
        assert_eq!(
            store.get(&hash).unwrap().unwrap().retention_tier,
            RetentionTier::Paid
        );
        // Friend policy changes cannot hide or demote independently purchased claims.
        state
            .set_friend_grants(vec![friend_grant(2, "friend", 1, now)])
            .await
            .unwrap();
        assert!(listed_classes(&app, 2, now).await.contains_key(&hash));
        state.set_friend_grants(vec![]).await.unwrap();
        assert!(listed_classes(&app, 2, now).await.contains_key(&hash));
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/{hash}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[CONTENT_TYPE], "application/octet-stream");
        assert_eq!(
            response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .as_ref(),
            b"paid"
        );
        assert_eq!(
            app.clone()
                .oneshot(upload_request(2, &[1; 13], now))
                .await
                .unwrap()
                .status(),
            StatusCode::INSUFFICIENT_STORAGE
        );
        let wrong_hash = Request::builder()
            .method(Method::PUT)
            .uri("/upload")
            .header(CONTENT_TYPE, "text/plain")
            .header(CONTENT_LENGTH, 4)
            .header(&X_SHA_256, &hash)
            .header(
                AUTHORIZATION,
                operation_authorization_for(
                    2,
                    Some(&hex::encode(Sha256::digest(b"else"))),
                    now,
                    "upload",
                ),
            )
            .body(Body::from("paid"))
            .unwrap();
        assert_eq!(
            app.clone().oneshot(wrong_hash).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn signed_upload_round_trips_and_supports_ranges() {
        let directory = tempfile::tempdir().unwrap();
        let store = Store::open(crate::store::StoreConfig {
            root: directory.path().join("data"),
            quota_bytes: 1024,
            max_blob_bytes: 1024,
        })
        .unwrap();
        let app = router(
            AppState::new(
                store,
                BlossomConfig {
                    server_metadata: ServerMetadata::default(),
                    public_base_url: Url::parse("http://node.example/").unwrap(),
                    accepted_server_names: vec!["node.example".into()],
                    allowed_pubkeys: vec![
                        "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798".into(),
                    ],
                    friend_grants: Vec::new(),
                    open_shelter: false,
                    max_concurrent_writes: 4,
                    mirror_proxy: None,
                },
            )
            .unwrap(),
        );
        let bytes = b"hello wildbloom";
        let hash = hex::encode(Sha256::digest(bytes));
        let now = unix_time();
        let preflight = Request::builder()
            .method(Method::HEAD)
            .uri("/upload")
            .header(&X_CONTENT_TYPE, "text/plain")
            .header(&X_CONTENT_LENGTH, bytes.len())
            .header(&X_SHA_256, &hash)
            .header(AUTHORIZATION, upload_authorization(&hash, now))
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(preflight).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .is_empty()
        );

        let missing_length = Request::builder()
            .method(Method::HEAD)
            .uri("/upload")
            .header(&X_CONTENT_TYPE, "text/plain")
            .header(&X_SHA_256, &hash)
            .header(AUTHORIZATION, upload_authorization(&hash, now))
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(missing_length).await.unwrap();
        assert_eq!(response.status(), StatusCode::LENGTH_REQUIRED);
        assert_eq!(
            response.headers()[&X_REASON],
            "missing X-Content-Length header"
        );

        let upload = Request::builder()
            .method(Method::PUT)
            .uri("/upload")
            .header(CONTENT_TYPE, "text/plain")
            .header(CONTENT_LENGTH, bytes.len())
            .header(&X_SHA_256, &hash)
            .header(AUTHORIZATION, upload_authorization(&hash, now))
            .body(Body::from(bytes.as_slice()))
            .unwrap();
        let response = app.clone().oneshot(upload).await.unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let descriptor: serde_json::Value =
            serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(descriptor["sha256"], hash);
        assert_eq!(descriptor["url"], format!("http://node.example/{hash}.txt"));

        let download = Request::builder()
            .uri(format!("/{hash}.txt"))
            .header(RANGE, "bytes=6-14")
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(download).await.unwrap();
        assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(response.headers()[CONTENT_RANGE], "bytes 6-14/15");
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            &bytes[6..15]
        );

        let delete = Request::builder()
            .method(Method::DELETE)
            .uri(format!("/{hash}"))
            .header(AUTHORIZATION, operation_authorization(&hash, now, "delete"))
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(delete).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let deleted: serde_json::Value =
            serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(deleted["sha256"], hash);
        assert_eq!(deleted["blobDeleted"], true);

        let missing = Request::builder()
            .uri(format!("/{hash}"))
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.oneshot(missing).await.unwrap().status(),
            StatusCode::NOT_FOUND
        );
    }

    /// What a synthetic transport does when the router asks it for bytes.
    #[derive(Debug, Clone)]
    enum FakeOutcome {
        Serve {
            bytes: Vec<u8>,
            declared_size: u64,
            content_type: Option<&'static str>,
        },
        Unreachable,
    }

    /// An in-memory [`BlobFetcher`] that records every request it receives.
    struct FakeFetcher {
        outcome: FakeOutcome,
        requests: Mutex<Vec<FetchRequest>>,
    }

    impl FakeFetcher {
        fn serving(bytes: &[u8]) -> Arc<Self> {
            Self::with(FakeOutcome::Serve {
                bytes: bytes.to_vec(),
                declared_size: bytes.len() as u64,
                content_type: Some("text/plain"),
            })
        }

        fn with(outcome: FakeOutcome) -> Arc<Self> {
            Arc::new(Self {
                outcome,
                requests: Mutex::new(Vec::new()),
            })
        }

        fn requests(&self) -> Vec<FetchRequest> {
            self.requests.lock().unwrap().clone()
        }
    }

    impl BlobFetcher for FakeFetcher {
        fn fetch(&self, request: FetchRequest) -> BoxFuture<'_, Result<FetchedBlob, FetchError>> {
            self.requests.lock().unwrap().push(request);
            let outcome = self.outcome.clone();
            Box::pin(async move {
                match outcome {
                    FakeOutcome::Unreachable => {
                        Err(FetchError::Unreachable("synthetic outage".into()))
                    }
                    FakeOutcome::Serve {
                        bytes,
                        declared_size,
                        content_type,
                    } => {
                        // Two chunks, so the router's streaming path is exercised.
                        let split = bytes.len() / 2;
                        let chunks = vec![
                            Ok(Bytes::copy_from_slice(&bytes[..split])),
                            Ok(Bytes::copy_from_slice(&bytes[split..])),
                        ];
                        Ok(FetchedBlob {
                            path: FetchPath::Loopback,
                            size: declared_size,
                            content_type: content_type.map(str::to_owned),
                            body: futures_util::stream::iter(chunks).boxed(),
                        })
                    }
                }
            })
        }
    }

    fn open_store(directory: &tempfile::TempDir) -> Store {
        Store::open(crate::store::StoreConfig {
            root: directory.path().join("data"),
            quota_bytes: 1024,
            max_blob_bytes: 1024,
        })
        .unwrap()
    }

    fn test_config() -> BlossomConfig {
        BlossomConfig {
            server_metadata: ServerMetadata::default(),
            public_base_url: Url::parse("http://node.example/").unwrap(),
            accepted_server_names: vec!["node.example".into()],
            allowed_pubkeys: vec![
                "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798".into(),
            ],
            friend_grants: Vec::new(),
            open_shelter: false,
            max_concurrent_writes: 4,
            mirror_proxy: None,
        }
    }

    #[tokio::test]
    async fn owner_active_content_downloads_without_changing_bytes_or_range_support() {
        for content_type in [
            "text/html",
            "Text/HTML; charset=utf-8",
            "application/xhtml+xml",
            "image/svg+xml",
            "text/xml; charset=utf-8",
            "application/xml",
            "application/rss+xml",
            "application/xslt+xml",
        ] {
            let directory = tempfile::tempdir().unwrap();
            let bytes = b"<!--ftypavif--><svg xmlns=\"http://www.w3.org/2000/svg\"></svg>";
            let hash = hex::encode(Sha256::digest(bytes));
            let state = AppState::new(open_store(&directory), test_config()).unwrap();
            let app = router(state);
            let upload = Request::builder()
                .method(Method::PUT)
                .uri("/upload")
                .header(CONTENT_TYPE, content_type)
                .header(CONTENT_LENGTH, bytes.len())
                .header(&X_SHA_256, &hash)
                .header(AUTHORIZATION, upload_authorization(&hash, unix_time()))
                .body(Body::from(bytes.as_slice()))
                .unwrap();
            assert_eq!(
                app.clone().oneshot(upload).await.unwrap().status(),
                StatusCode::CREATED
            );
            for (method, range, expected_status, expected_bytes) in [
                (Method::GET, None, StatusCode::OK, bytes.as_slice()),
                (Method::HEAD, None, StatusCode::OK, b"".as_slice()),
                (
                    Method::GET,
                    Some("bytes=0-13"),
                    StatusCode::PARTIAL_CONTENT,
                    &bytes[..14],
                ),
            ] {
                // The suffix is untrusted and must not override the stored MIME policy.
                let mut request = Request::builder()
                    .method(method)
                    .uri(format!("/{hash}.avif"));
                if let Some(range) = range {
                    request = request.header(RANGE, range);
                }
                let response = app
                    .clone()
                    .oneshot(request.body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                assert_eq!(response.status(), expected_status);
                assert_eq!(
                    response.headers()[CONTENT_TYPE],
                    "application/octet-stream",
                    "{content_type}"
                );
                assert_eq!(response.headers()[&X_CONTENT_TYPE_OPTIONS], "nosniff");
                assert_eq!(
                    response.headers()[CONTENT_DISPOSITION],
                    format!("attachment; filename=\"{hash}.bin\"")
                );
                assert_eq!(response.headers()[ACCEPT_RANGES], "bytes");
                assert_eq!(response.headers()[ETAG], format!("\"{hash}\""));
                assert_eq!(
                    response.into_body().collect().await.unwrap().to_bytes(),
                    expected_bytes
                );
            }
        }
    }

    #[tokio::test]
    async fn owner_passive_content_keeps_its_mime_type_and_gets_nosniff() {
        for content_type in [
            "image/png",
            "image/avif",
            "video/mp4",
            "audio/ogg",
            "text/plain",
            "application/octet-stream",
        ] {
            let directory = tempfile::tempdir().unwrap();
            let bytes = b"unchanged owner bytes";
            let hash = hex::encode(Sha256::digest(bytes));
            let store = open_store(&directory);
            let reservation = match store
                .begin_upload(&hash, bytes.len() as u64, &pubkey_for(1), content_type)
                .unwrap()
            {
                UploadStart::Reserved(reservation) => reservation,
                _ => panic!("fresh blob must reserve storage"),
            };
            std::fs::write(reservation.temp_path(), bytes).unwrap();
            reservation.commit(&hash, bytes.len() as u64).unwrap();
            let app = router(AppState::new(store, test_config()).unwrap());
            let response = app
                .oneshot(
                    Request::builder()
                        .uri(format!("/{hash}.html"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()[CONTENT_TYPE], content_type);
            assert_eq!(response.headers()[&X_CONTENT_TYPE_OPTIONS], "nosniff");
            assert!(!response.headers().contains_key(CONTENT_DISPOSITION));
            assert_eq!(
                response.into_body().collect().await.unwrap().to_bytes(),
                bytes.as_slice()
            );
        }
    }

    #[tokio::test]
    async fn shell_tombstone_blocks_mirrors_before_fetch_and_only_owner_upload_restores() {
        let directory = tempfile::tempdir().unwrap();
        let bytes = b"shell policy crosses router boundaries";
        let hash = hex::encode(Sha256::digest(bytes));
        let fetcher = FakeFetcher::serving(bytes);
        let mut config = test_config();
        let now = unix_time();
        config
            .friend_grants
            .push(friend_grant(2, "test-grant", 1, now));
        config.open_shelter = true;
        let state =
            AppState::with_fetcher(open_store(&directory), config, fetcher.clone()).unwrap();
        let app = router(state.clone());
        assert_eq!(
            app.clone()
                .oneshot(upload_request(1, bytes, now))
                .await
                .unwrap()
                .status(),
            StatusCode::CREATED
        );
        state
            .write_tombstone(crate::Tombstone {
                hash: hash.clone(),
                signer_pubkey: pubkey_for(1),
                created_at: now,
            })
            .await
            .unwrap();
        assert_eq!(download(&app, &hash).await.0, StatusCode::NOT_FOUND);
        for signer in [1, 2, 3] {
            assert_eq!(
                app.clone()
                    .oneshot(mirror_request_for(&hash, now, signer))
                    .await
                    .unwrap()
                    .status(),
                StatusCode::FORBIDDEN
            );
        }
        assert!(fetcher.requests().is_empty());
        assert_eq!(
            app.clone()
                .oneshot(upload_request(2, bytes, now))
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        assert!(state.store().tombstone(&hash).unwrap().is_some());
        assert_eq!(
            app.clone()
                .oneshot(upload_request(1, bytes, now))
                .await
                .unwrap()
                .status(),
            StatusCode::CREATED
        );
        assert!(state.store().tombstone(&hash).unwrap().is_none());
        assert_eq!(download(&app, &hash).await.1, bytes.as_slice());
    }

    #[derive(Debug)]
    struct ReservedPrefixProbe {
        database: std::path::PathBuf,
        seen: Mutex<Vec<usize>>,
    }

    impl crate::AdmissionFilter for ReservedPrefixProbe {
        fn inspect(&self, prefix: &[u8]) -> crate::AdmissionDecision {
            let connection = rusqlite::Connection::open(&self.database).unwrap();
            let reserved: i64 = connection
                .query_row("SELECT SUM(size) FROM reservations", [], |row| row.get(0))
                .unwrap();
            assert_eq!(reserved, 8192, "filter must run after reservation");
            assert_eq!(prefix.len(), 4096);
            self.seen.lock().unwrap().push(prefix.len());
            crate::AdmissionDecision::Reject
        }
    }

    #[tokio::test]
    async fn admission_refuses_upload_and_mirror_at_four_kib_and_releases_the_reservation() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("data");
        let filter = Arc::new(ReservedPrefixProbe {
            database: root.join("wildbloom.sqlite3"),
            seen: Mutex::new(Vec::new()),
        });
        let store = Store::open_with_admission_filter(
            crate::StoreConfig {
                root,
                quota_bytes: 100_000,
                max_blob_bytes: 20_000,
            },
            Some(filter.clone()),
        )
        .unwrap();
        let bytes = [0; 8192];
        let hash = hex::encode(Sha256::digest(bytes));
        let state =
            AppState::with_fetcher(store.clone(), test_config(), FakeFetcher::serving(&bytes))
                .unwrap();
        let app = router(state);
        let mut request = upload_request(1, &bytes, unix_time());
        let chunks = futures_util::stream::iter([0, 1]).map(|index| {
            assert_eq!(index, 0, "rejected upload must not consume the next chunk");
            Ok::<_, std::io::Error>(Bytes::from(vec![0; 4096]))
        });
        *request.body_mut() = Body::from_stream(chunks);
        assert_eq!(
            app.clone().oneshot(request).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(store.stats().unwrap().reserved_bytes, 0);
        assert!(store.get(&hash).unwrap().is_none());
        assert_eq!(
            app.clone()
                .oneshot(mirror_request(&hash, unix_time()))
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(store.stats().unwrap().reserved_bytes, 0);
        assert!(store.repair_sources(&hash).unwrap().is_empty());
        assert_eq!(*filter.seen.lock().unwrap(), vec![4096, 4096]);
        assert_eq!(
            std::fs::read_dir(store.config().root.join("tmp"))
                .unwrap()
                .count(),
            0
        );
    }

    #[tokio::test]
    async fn simultaneous_policy_updates_cannot_restore_a_removed_owner() {
        let directory = tempfile::tempdir().unwrap();
        let mut config = test_config();
        config.allowed_pubkeys.push(pubkey_for(2));
        let state = AppState::new(open_store(&directory), config).unwrap();
        // Hold one permit so both changes wait at the reconcile boundary.
        // Poll both futures once before releasing it: on the old code both
        // captured the old owner set, and the friend update restored owner 2.
        let held = state
            .inner
            .write_slots
            .clone()
            .acquire_owned()
            .await
            .unwrap();
        let owner_state = state.clone();
        let friend_state = state.clone();
        let remove_owner = owner_state.set_owner_keys(vec![pubkey_for(1)]);
        let add_friend =
            friend_state.set_friend_grants(vec![friend_grant(3, "new-grant", 1, unix_time())]);
        tokio::pin!(remove_owner, add_friend);
        assert!(futures_util::poll!(&mut remove_owner).is_pending());
        assert!(futures_util::poll!(&mut add_friend).is_pending());
        drop(held);
        let (owner_result, friend_result) = tokio::join!(remove_owner, add_friend);
        owner_result.unwrap();
        friend_result.unwrap();
        let policy = state.policy().await;
        assert!(
            !policy.owner_pubkeys.contains(&pubkey_for(2)),
            "friend update must not restore a revoked owner"
        );
        assert!(policy.friend_grants.contains_key(&pubkey_for(3)));
    }

    #[tokio::test]
    async fn server_information_uses_the_shell_identity() {
        let directory = tempfile::tempdir().unwrap();
        let mut config = test_config();
        config.server_metadata = ServerMetadata {
            name: "Example Keeper".into(),
            software: "https://example.com/keeper".into(),
        };
        let app = router(AppState::new(open_store(&directory), config).unwrap());
        let response = app
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let info: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(info["name"], "Example Keeper");
        assert_eq!(info["software"], "https://example.com/keeper");
    }

    #[test]
    fn server_information_refuses_unsafe_metadata() {
        let directory = tempfile::tempdir().unwrap();
        let mut config = test_config();
        config.server_metadata.name = "bad\nname".into();
        let result = AppState::new(open_store(&directory), config);
        assert!(matches!(
            result,
            Err(BlossomConfigError::InvalidServerMetadata)
        ));
    }

    #[test]
    fn accepts_a_url_shaped_accepted_server_name() {
        // Contract B12: `accepted_server_names` may be a bare host or a full
        // `http`/`https` URL, matching the shape a BUD-11 `server` tag
        // actually carries on the wire.
        let directory = tempfile::tempdir().unwrap();
        let mut config = test_config();
        config.accepted_server_names = vec!["https://node.example".into()];
        assert!(AppState::new(open_store(&directory), config).is_ok());
    }

    fn mirror_request(hash: &str, now: u64) -> Request<Body> {
        mirror_request_for(hash, now, 1)
    }

    fn mirror_request_for(hash: &str, now: u64, secret: u64) -> Request<Body> {
        Request::builder()
            .method(Method::PUT)
            .uri("/mirror")
            .header(CONTENT_TYPE, "application/json")
            .header(
                AUTHORIZATION,
                operation_authorization_for(secret, Some(hash), now, "upload"),
            )
            .body(Body::from(format!(
                r#"{{"url":"https://origin.example/{hash}"}}"#
            )))
            .unwrap()
    }

    fn native_mirror_request(hash: &str, now: u64, secret: u64) -> Request<Body> {
        let mut request = mirror_request_for(hash, now, secret);
        let node = "ugq2dinbugq2dinbugq2dinbugq2dinbugq2dinbugq2dinbugqq";
        *request.body_mut() = Body::from(
            serde_json::json!({ "url": format!("fsl://{node}/{hash}.bin") }).to_string(),
        );
        request
    }

    #[tokio::test]
    async fn a_native_mirror_reaches_its_adapter_and_records_only_verified_repair_evidence() {
        let directory = tempfile::tempdir().unwrap();
        let bytes = b"native mirror contract T6";
        let hash = hex::encode(Sha256::digest(bytes));
        let fetcher = FakeFetcher::serving(bytes);
        let state =
            AppState::with_fetcher(open_store(&directory), test_config(), fetcher.clone()).unwrap();
        let app = router(state.clone());
        assert_eq!(
            app.clone()
                .oneshot(native_mirror_request(&hash, unix_time(), 1))
                .await
                .unwrap()
                .status(),
            StatusCode::CREATED
        );
        assert_eq!(download(&app, &hash).await.1, bytes.as_slice());
        let sources = state.store().repair_sources(&hash).unwrap();
        assert_eq!(sources.len(), 1);
        assert!(sources[0].source_url.starts_with("fsl://"));
        std::fs::remove_file(state.store().blob_path(&hash)).unwrap();
        assert_eq!(state.repair_once().await.unwrap().repaired, 1);
        assert_eq!(download(&app, &hash).await.1, bytes.as_slice());
        assert_eq!(fetcher.requests().len(), 2);
        assert_eq!(
            fetcher.requests()[1].expected_size,
            Some(bytes.len() as u64)
        );
    }

    #[tokio::test]
    async fn native_mirror_admission_rejects_bad_scope_and_bad_urls_before_fetching() {
        let directory = tempfile::tempdir().unwrap();
        let bytes = b"authorised native bytes";
        let hash = hex::encode(Sha256::digest(bytes));
        let fetcher = FakeFetcher::serving(bytes);
        let state =
            AppState::with_fetcher(open_store(&directory), test_config(), fetcher.clone()).unwrap();
        let app = router(state.clone());
        // Since 0.5.0 a valid signer with no owner, friend or paid claim
        // falls through to the guest tier, which is closed in this config.
        assert_eq!(
            app.clone()
                .oneshot(native_mirror_request(&hash, unix_time(), 2))
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        let mut wrong_hash = native_mirror_request(&hash, unix_time(), 1);
        wrong_hash.headers_mut().insert(
            AUTHORIZATION,
            operation_authorization_for(1, Some(&"a".repeat(64)), unix_time(), "upload")
                .parse()
                .unwrap(),
        );
        assert_eq!(
            app.clone().oneshot(wrong_hash).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
        let mut absent = native_mirror_request(&hash, unix_time(), 1);
        absent.headers_mut().remove(AUTHORIZATION);
        assert_eq!(
            app.clone().oneshot(absent).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
        let node = "ugq2dinbugq2dinbugq2dinbugq2dinbugq2dinbugq2dinbugqq";
        for url in [
            format!("fsl://user@{node}/{hash}"),
            format!("fsl://{node}:123/{hash}"),
            format!("fsl://{node}/{hash}?token=value"),
            format!("fsl://{node}/{hash}#fragment"),
            format!("fsl://{node}/extra/{hash}"),
            format!("fsl://{node}/not-a-hash"),
            format!("file:///{hash}"),
            format!("unknown://{node}/{hash}"),
            format!("https://127.0.0.1/{hash}"),
            format!("http://origin.example/{hash}"),
        ] {
            let mut request = native_mirror_request(&hash, unix_time(), 1);
            *request.body_mut() = Body::from(serde_json::json!({ "url": url }).to_string());
            assert_eq!(
                app.clone().oneshot(request).await.unwrap().status(),
                StatusCode::FORBIDDEN
            );
        }
        assert!(fetcher.requests().is_empty());
        assert_eq!(state.store().stats().unwrap().blobs, 0);
        assert!(state.store().repair_sources(&hash).unwrap().is_empty());
    }

    #[tokio::test]
    async fn native_mirrors_keep_quota_length_and_digest_failures_atomic() {
        let bytes = b"complete native blob";
        let hash = hex::encode(Sha256::digest(bytes));
        let mut corrupt = bytes.to_vec();
        corrupt[0] ^= 1;
        for (returned, declared) in [
            (bytes.to_vec(), 2048),
            (bytes[..5].to_vec(), bytes.len() as u64),
            (corrupt, bytes.len() as u64),
        ] {
            let directory = tempfile::tempdir().unwrap();
            let fetcher = FakeFetcher::with(FakeOutcome::Serve {
                bytes: returned,
                declared_size: declared,
                content_type: None,
            });
            let state =
                AppState::with_fetcher(open_store(&directory), test_config(), fetcher.clone())
                    .unwrap();
            let response = router(state.clone())
                .oneshot(native_mirror_request(&hash, unix_time(), 1))
                .await
                .unwrap();
            assert!(!response.status().is_success());
            assert_eq!(
                fetcher.requests().len(),
                1,
                "source reached only after authorisation"
            );
            assert_eq!(state.store().stats().unwrap().blobs, 0);
            assert_eq!(state.store().stats().unwrap().reserved_bytes, 0);
            assert!(state.store().repair_sources(&hash).unwrap().is_empty());
            assert_eq!(
                std::fs::read_dir(state.store().config().root.join("tmp"))
                    .unwrap()
                    .count(),
                0
            );
        }
    }

    #[tokio::test]
    async fn a_tor_only_node_does_not_fall_back_when_a_native_source_is_supplied() {
        let directory = tempfile::tempdir().unwrap();
        let proxy_trap = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = test_config();
        config.mirror_proxy =
            Some(Url::parse(&format!("socks5h://{}", proxy_trap.local_addr().unwrap())).unwrap());
        let state = AppState::new(open_store(&directory), config).unwrap();
        let hash = "a".repeat(64);
        let response = router(state.clone())
            .oneshot(native_mirror_request(&hash, unix_time(), 1))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert!(
            std::str::from_utf8(&body)
                .unwrap()
                .contains("not supported by the configured transport")
        );
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), proxy_trap.accept())
                .await
                .is_err()
        );
        assert_eq!(state.store().stats().unwrap().blobs, 0);
    }

    async fn stored_blobs(app: &Router) -> (u64, u64) {
        let health = Request::builder()
            .uri("/healthz")
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(health).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body: serde_json::Value =
            serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        (
            body["storage"]["blobs"].as_u64().unwrap(),
            body["storage"]["reserved_bytes"].as_u64().unwrap(),
        )
    }

    async fn download(app: &Router, hash: &str) -> (StatusCode, Bytes) {
        let request = Request::builder()
            .uri(format!("/{hash}"))
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, body)
    }

    #[tokio::test]
    async fn an_existing_local_blob_does_not_verify_an_unread_remote_body() {
        let directory = tempfile::tempdir().unwrap();
        let bytes = b"locally verified bytes";
        let hash = hex::encode(Sha256::digest(bytes));
        let fetcher = FakeFetcher::with(FakeOutcome::Serve {
            bytes: vec![0; bytes.len()],
            declared_size: bytes.len() as u64,
            content_type: None,
        });
        let state =
            AppState::with_fetcher(open_store(&directory), test_config(), fetcher.clone()).unwrap();
        let app = router(state.clone());
        assert_eq!(
            app.clone()
                .oneshot(upload_request(1, bytes, unix_time()))
                .await
                .unwrap()
                .status(),
            StatusCode::CREATED,
        );
        assert_eq!(
            app.oneshot(mirror_request(&hash, unix_time()))
                .await
                .unwrap()
                .status(),
            StatusCode::OK,
        );
        std::fs::remove_file(state.store().blob_path(&hash)).unwrap();
        let report = state.repair_once().await.unwrap();
        assert_eq!(report.unrepaired, vec![hash]);
        // The body was never checked. It must not become a repair source.
        assert_eq!(fetcher.requests().len(), 1);
    }

    #[tokio::test]
    async fn mirror_and_repair_stream_through_the_configured_fetcher() {
        let directory = tempfile::tempdir().unwrap();
        let bytes = b"bytes carried by an explicit transport adapter";
        let hash = hex::encode(Sha256::digest(bytes));
        let fetcher = FakeFetcher::serving(bytes);
        let state =
            AppState::with_fetcher(open_store(&directory), test_config(), fetcher.clone()).unwrap();
        assert!(state.can_fetch());
        let app = router(state.clone());
        let now = unix_time();

        let response = app
            .clone()
            .oneshot(mirror_request(&hash, now))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let descriptor: serde_json::Value =
            serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(descriptor["sha256"], hash);
        assert_eq!(descriptor["size"], bytes.len() as u64);
        assert_eq!(descriptor["type"], "text/plain");
        assert_eq!(
            download(&app, &hash).await,
            (StatusCode::OK, Bytes::copy_from_slice(bytes))
        );

        let requests = fetcher.requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].sha256, hash);
        assert_eq!(
            requests[0].source.as_str(),
            format!("https://origin.example/{hash}")
        );
        assert_eq!(requests[0].expected_size, None);

        // Deliberate local loss, then repair from the recorded source through
        // the same adapter.  The router knows the exact size this time.
        std::fs::remove_file(state.store().blob_path(&hash)).unwrap();
        assert_eq!(download(&app, &hash).await.0, StatusCode::NOT_FOUND);
        let report = state.repair_once().await.unwrap();
        assert_eq!(
            report,
            RepairReport {
                candidates: 1,
                repaired: 1,
                unrepaired: Vec::new(),
            }
        );
        let requests = fetcher.requests();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[1].sha256, hash);
        assert_eq!(requests[1].expected_size, Some(bytes.len() as u64));
        let integrity = state.store().verify_integrity().unwrap();
        assert!(integrity.missing.is_empty() && integrity.corrupted.is_empty());
        assert_eq!(
            download(&app, &hash).await,
            (StatusCode::OK, Bytes::copy_from_slice(bytes))
        );
    }

    #[tokio::test]
    async fn repair_uses_a_lane_source_and_skips_a_scheme_no_fetcher_speaks() {
        // Contract item B14: a recorded fsl:// source repairs through the
        // registered fetcher, and a source in a scheme nothing speaks is a
        // skipped source, never a fatal error.
        let directory = tempfile::tempdir().unwrap();
        let bytes = b"bytes that come home over the native lane";
        let hash = hex::encode(Sha256::digest(bytes));
        let fetcher = FakeFetcher::serving(bytes);
        let state =
            AppState::with_fetcher(open_store(&directory), test_config(), fetcher.clone()).unwrap();
        let app = router(state.clone());
        let now = unix_time();

        // The blob arrives normally, then its repair sources are recorded: a
        // lane source (as a shell records from a peer's card) and a source in
        // a scheme no registered fetcher will ever speak.
        let response = app
            .clone()
            .oneshot(upload_request(1, bytes, now))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let node = "b".repeat(52);
        let lane_source = format!("fsl://{node}/{hash}");
        state
            .store()
            .record_repair_source(&hash, &format!("junk://nowhere/{hash}"))
            .unwrap();
        state
            .store()
            .record_repair_source(&hash, &lane_source)
            .unwrap();

        // Deliberate local loss, then repair.  The junk scheme is skipped
        // (the fake fetcher records every request it sees, so we can prove
        // which sources were actually tried) and the lane source repairs.
        std::fs::remove_file(state.store().blob_path(&hash)).unwrap();
        let report = state.repair_once().await.unwrap();
        assert_eq!(
            report,
            RepairReport {
                candidates: 1,
                repaired: 1,
                unrepaired: Vec::new(),
            }
        );
        let requests = fetcher.requests();
        assert_eq!(requests.len(), 1, "one source fetched: {requests:#?}");
        assert_eq!(requests[0].source.as_str(), lane_source);
        assert_eq!(requests[0].sha256, hash);
        let integrity = state.store().verify_integrity().unwrap();
        assert!(integrity.missing.is_empty() && integrity.corrupted.is_empty());

        // A lane source that names a different blob is refused before the
        // fetcher ever sees it.
        let other = "c".repeat(64);
        state
            .store()
            .record_repair_source(&hash, &format!("fsl://{node}/{other}"))
            .unwrap();
        std::fs::remove_file(state.store().blob_path(&hash)).unwrap();
        let report = state.repair_once().await.unwrap();
        assert_eq!(report.repaired, 1);
        let requests = fetcher.requests();
        assert_eq!(requests.len(), 2, "the mismatched source was never tried");
        assert_eq!(requests[1].source.as_str(), lane_source);
    }

    #[tokio::test]
    async fn a_mirror_restores_a_missing_or_truncated_local_copy() {
        let directory = tempfile::tempdir().unwrap();
        let bytes = b"bytes whose local file was lost";
        let hash = hex::encode(Sha256::digest(bytes));
        let fetcher = FakeFetcher::serving(bytes);
        let state =
            AppState::with_fetcher(open_store(&directory), test_config(), fetcher.clone()).unwrap();
        let app = router(state.clone());
        assert_eq!(
            app.clone()
                .oneshot(upload_request(1, bytes, unix_time()))
                .await
                .unwrap()
                .status(),
            StatusCode::CREATED,
        );
        let path = state.store().blob_path(&hash);

        for damage in ["missing", "truncated"] {
            if damage == "missing" {
                std::fs::remove_file(&path).unwrap();
            } else {
                std::fs::write(&path, &bytes[..4]).unwrap();
            }
            assert_eq!(
                app.clone()
                    .oneshot(mirror_request(&hash, unix_time()))
                    .await
                    .unwrap()
                    .status(),
                StatusCode::CREATED,
                "a {damage} local copy must be restored, not answered from the index",
            );
            assert_eq!(
                download(&app, &hash).await,
                (StatusCode::OK, Bytes::copy_from_slice(bytes))
            );
            assert_eq!(stored_blobs(&app).await, (1, 0));
            let integrity = state.store().verify_integrity().unwrap();
            assert!(integrity.missing.is_empty() && integrity.corrupted.is_empty());
        }
        // These bodies were read and verified, so the source is now evidence.
        let sources = state.store().repair_sources(&hash).unwrap();
        assert_eq!(sources.len(), 1);
        assert!(sources[0].verified_at.is_some());
        assert_eq!(fetcher.requests().len(), 2);
    }

    #[tokio::test]
    async fn a_wrong_body_cannot_restore_a_missing_local_copy() {
        let directory = tempfile::tempdir().unwrap();
        let bytes = b"the bytes the owner uploaded";
        let hash = hex::encode(Sha256::digest(bytes));
        let mut delivered = bytes.to_vec();
        delivered[0] ^= 0x01;
        let fetcher = FakeFetcher::with(FakeOutcome::Serve {
            bytes: delivered,
            declared_size: bytes.len() as u64,
            content_type: None,
        });
        let state = AppState::with_fetcher(open_store(&directory), test_config(), fetcher).unwrap();
        let app = router(state.clone());
        assert_eq!(
            app.clone()
                .oneshot(upload_request(1, bytes, unix_time()))
                .await
                .unwrap()
                .status(),
            StatusCode::CREATED,
        );
        std::fs::remove_file(state.store().blob_path(&hash)).unwrap();
        assert_eq!(
            app.clone()
                .oneshot(mirror_request(&hash, unix_time()))
                .await
                .unwrap()
                .status(),
            StatusCode::CONFLICT,
        );
        assert_eq!(stored_blobs(&app).await, (1, 0));
        assert_eq!(download(&app, &hash).await.0, StatusCode::NOT_FOUND);
        assert!(state.store().repair_sources(&hash).unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_upload_restores_a_missing_local_copy() {
        let directory = tempfile::tempdir().unwrap();
        let bytes = b"bytes the owner still holds";
        let hash = hex::encode(Sha256::digest(bytes));
        let state = AppState::new(open_store(&directory), test_config()).unwrap();
        let app = router(state.clone());
        assert_eq!(
            app.clone()
                .oneshot(upload_request(1, bytes, unix_time()))
                .await
                .unwrap()
                .status(),
            StatusCode::CREATED,
        );
        std::fs::remove_file(state.store().blob_path(&hash)).unwrap();
        assert_eq!(
            app.clone()
                .oneshot(upload_request(1, bytes, unix_time()))
                .await
                .unwrap()
                .status(),
            StatusCode::CREATED,
        );
        assert_eq!(
            download(&app, &hash).await,
            (StatusCode::OK, Bytes::copy_from_slice(bytes))
        );
    }

    #[tokio::test]
    async fn mirror_rejects_bytes_that_do_not_match_the_requested_hash() {
        let directory = tempfile::tempdir().unwrap();
        let expected = b"the bytes the signer authorised";
        let hash = hex::encode(Sha256::digest(expected));
        // Same length, one bit flipped: only the digest can tell them apart.
        let mut delivered = expected.to_vec();
        delivered[0] ^= 0x01;
        let fetcher = FakeFetcher::with(FakeOutcome::Serve {
            bytes: delivered,
            declared_size: expected.len() as u64,
            content_type: None,
        });
        let state = AppState::with_fetcher(open_store(&directory), test_config(), fetcher).unwrap();
        let app = router(state);

        let response = app
            .clone()
            .oneshot(mirror_request(&hash, unix_time()))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert_eq!(
            response.headers()[&X_REASON],
            "mirror origin returned the wrong blob"
        );
        assert_eq!(stored_blobs(&app).await, (0, 0));
        assert_eq!(download(&app, &hash).await.0, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn mirror_rejects_a_stream_shorter_than_its_declared_size() {
        let directory = tempfile::tempdir().unwrap();
        let bytes = b"a stream that stops early";
        let hash = hex::encode(Sha256::digest(bytes));
        let fetcher = FakeFetcher::with(FakeOutcome::Serve {
            bytes: bytes.to_vec(),
            declared_size: bytes.len() as u64 + 1,
            content_type: None,
        });
        let state = AppState::with_fetcher(open_store(&directory), test_config(), fetcher).unwrap();
        let app = router(state);

        let response = app
            .clone()
            .oneshot(mirror_request(&hash, unix_time()))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(
            response.headers()[&X_REASON],
            "mirror origin did not match Content-Length"
        );
        assert_eq!(stored_blobs(&app).await, (0, 0));
    }

    #[tokio::test]
    async fn mirror_reports_an_unreachable_source_as_bad_gateway() {
        let directory = tempfile::tempdir().unwrap();
        let hash = hex::encode(Sha256::digest(b"never delivered"));
        let fetcher = FakeFetcher::with(FakeOutcome::Unreachable);
        let state = AppState::with_fetcher(open_store(&directory), test_config(), fetcher).unwrap();
        let app = router(state);

        let response = app
            .clone()
            .oneshot(mirror_request(&hash, unix_time()))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(
            response.headers()[&X_REASON],
            "mirror origin could not be reached"
        );
        assert_eq!(stored_blobs(&app).await, (0, 0));
    }

    #[tokio::test]
    async fn mirroring_stays_disabled_without_a_transport() {
        let directory = tempfile::tempdir().unwrap();
        let state = AppState::new(open_store(&directory), test_config()).unwrap();
        assert!(!state.can_fetch());
        let app = router(state.clone());
        let hash = hex::encode(Sha256::digest(b"unreachable by design"));

        let response = app
            .clone()
            .oneshot(mirror_request(&hash, unix_time()))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(response.headers()[&X_REASON], "mirroring is disabled");
        assert_eq!(
            state.repair_once().await.unwrap(),
            RepairReport {
                candidates: 0,
                repaired: 0,
                unrepaired: Vec::new(),
            }
        );
    }

    #[tokio::test]
    async fn open_shelter_is_mirror_only_and_guest_reads_are_opaque() {
        let directory = tempfile::tempdir().unwrap();
        let bytes = b"signed guest bytes";
        let hash = hex::encode(Sha256::digest(bytes));
        let fetcher = FakeFetcher::with(FakeOutcome::Serve {
            bytes: bytes.to_vec(),
            declared_size: bytes.len() as u64,
            content_type: Some("text/html"),
        });
        let mut config = test_config();
        config.open_shelter = true;
        let store = open_store(&directory);
        let state = AppState::with_fetcher(store.clone(), config, fetcher).unwrap();
        let app = router(state);
        let now = unix_time();

        let direct = Request::builder()
            .method(Method::PUT)
            .uri("/upload")
            .header(CONTENT_TYPE, "text/html")
            .header(CONTENT_LENGTH, bytes.len())
            .header(&X_SHA_256, &hash)
            .header(
                AUTHORIZATION,
                operation_authorization_for(2, Some(&hash), now, "upload"),
            )
            .body(Body::from(bytes.as_slice()))
            .unwrap();
        assert_eq!(
            app.clone().oneshot(direct).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );

        let mirrored = app
            .clone()
            .oneshot(mirror_request_for(&hash, now, 2))
            .await
            .unwrap();
        assert_eq!(mirrored.status(), StatusCode::CREATED);
        let metadata = store.get(&hash).unwrap().unwrap();
        assert_eq!(metadata.retention_tier, RetentionTier::Guest);
        assert!(metadata.opaque);

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/{hash}.html"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[CONTENT_TYPE], "application/octet-stream");
        assert_eq!(response.headers()[&X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(
            response.headers()[CONTENT_DISPOSITION],
            format!("attachment; filename=\"{hash}.bin\"")
        );
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            bytes.as_slice()
        );

        let guest_pubkey = pubkey_for(2);
        let listed = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/list/{guest_pubkey}?limit=1"))
                    .header(
                        AUTHORIZATION,
                        operation_authorization_for(2, None, now, "list"),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(listed.status(), StatusCode::OK);
        let listed: serde_json::Value =
            serde_json::from_slice(&listed.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(listed.as_array().unwrap().len(), 1);
        assert_eq!(listed[0]["sha256"], hash);
        assert_eq!(listed[0]["type"], "application/octet-stream");

        let cross_account = app
            .oneshot(
                Request::builder()
                    .uri(format!("/list/{guest_pubkey}"))
                    .header(
                        AUTHORIZATION,
                        operation_authorization_for(1, None, now, "list"),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cross_account.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn friend_direct_upload_respects_the_operator_grant_ceiling() {
        let directory = tempfile::tempdir().unwrap();
        let now = unix_time();
        let mut config = test_config();
        config.friend_grants.push(FriendGrant {
            pubkey: pubkey_for(2),
            byte_limit: 5,
            expires_at: now + 3600,
            grant_id: "test-friend".into(),
            issuer: None,
        });
        let app = router(AppState::new(open_store(&directory), config).unwrap());
        let bytes = b"six!!!";
        let hash = hex::encode(Sha256::digest(bytes));
        let request = Request::builder()
            .method(Method::PUT)
            .uri("/upload")
            .header(CONTENT_TYPE, "application/octet-stream")
            .header(CONTENT_LENGTH, bytes.len())
            .header(&X_SHA_256, &hash)
            .header(
                AUTHORIZATION,
                operation_authorization_for(2, Some(&hash), now, "upload"),
            )
            .body(Body::from(bytes.as_slice()))
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::INSUFFICIENT_STORAGE);
        assert_eq!(
            response.headers()[&X_REASON],
            "friend storage grant is full or expired"
        );
    }

    fn upload_request(secret: u64, bytes: &[u8], now: u64) -> Request<Body> {
        classed_upload_request(secret, bytes, now, &[])
    }

    fn classed_upload_request(
        secret: u64,
        bytes: &[u8],
        now: u64,
        classes: &[&str],
    ) -> Request<Body> {
        let hash = hex::encode(Sha256::digest(bytes));
        Request::builder()
            .method(Method::PUT)
            .uri("/upload")
            .header(CONTENT_TYPE, "text/plain")
            .header(CONTENT_LENGTH, bytes.len())
            .header(&X_SHA_256, &hash)
            .header(
                AUTHORIZATION,
                classed_authorization(secret, Some(&hash), now, "upload", classes),
            )
            .body(Body::from(bytes.to_vec()))
            .unwrap()
    }

    /// Every listed descriptor for `secret`, as `hash -> class`.
    async fn listed_classes(
        app: &Router,
        secret: u64,
        now: u64,
    ) -> BTreeMap<String, serde_json::Value> {
        let request = Request::builder()
            .uri(format!("/list/{}?limit=100", pubkey_for(secret)))
            .header(
                AUTHORIZATION,
                operation_authorization_for(secret, None, now, "list"),
            )
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let listed: serde_json::Value =
            serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        listed
            .as_array()
            .unwrap()
            .iter()
            .map(|descriptor| {
                (
                    descriptor["sha256"].as_str().unwrap().to_owned(),
                    descriptor["class"].clone(),
                )
            })
            .collect()
    }

    fn friend_grant(secret: u64, grant_id: &str, issuer: u64, now: u64) -> FriendGrant {
        FriendGrant {
            pubkey: pubkey_for(secret),
            byte_limit: 256,
            expires_at: now + 3600,
            grant_id: grant_id.to_owned(),
            issuer: Some(pubkey_for(issuer)),
        }
    }

    fn list_request(requester: u64, target: u64, now: u64) -> Request<Body> {
        Request::builder()
            .uri(format!("/list/{}", pubkey_for(target)))
            .header(
                AUTHORIZATION,
                operation_authorization_for(requester, None, now, "list"),
            )
            .body(Body::empty())
            .unwrap()
    }

    #[tokio::test]
    async fn listing_is_owner_set_scoped_and_revocation_takes_effect() {
        let directory = tempfile::tempdir().unwrap();
        let mut config = test_config();
        config.allowed_pubkeys.push(pubkey_for(2));
        let now = unix_time();
        config
            .friend_grants
            .push(friend_grant(3, "grant-three", 1, now));
        let state = AppState::new(open_store(&directory), config).unwrap();
        let app = router(state.clone());
        let bytes = b"second owner's bytes";
        assert_eq!(
            app.clone()
                .oneshot(upload_request(2, bytes, now))
                .await
                .unwrap()
                .status(),
            StatusCode::CREATED
        );
        let response = app.clone().oneshot(list_request(1, 2, now)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let descriptors: serde_json::Value =
            serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(descriptors[0]["sha256"], hex::encode(Sha256::digest(bytes)));
        for (requester, target) in [(1, 3), (3, 1), (3, 2), (4, 2)] {
            assert_eq!(
                app.clone()
                    .oneshot(list_request(requester, target, now))
                    .await
                    .unwrap()
                    .status(),
                StatusCode::UNAUTHORIZED
            );
        }
        let unsigned = Request::builder()
            .uri(format!("/list/{}", pubkey_for(2)))
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.clone().oneshot(unsigned).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
        state.set_owner_keys(vec![pubkey_for(1)]).await.unwrap();
        assert_eq!(
            app.clone()
                .oneshot(list_request(1, 2, now))
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            app.oneshot(list_request(2, 2, now)).await.unwrap().status(),
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn a_friend_lists_only_the_current_grants_claims() {
        let directory = tempfile::tempdir().unwrap();
        let now = unix_time();
        let mut config = test_config();
        config
            .friend_grants
            .push(friend_grant(2, "old-grant", 1, now));
        let state = AppState::new(open_store(&directory), config).unwrap();
        let app = router(state.clone());
        let old = b"old grant claim";
        assert_eq!(
            app.clone()
                .oneshot(upload_request(2, old, now))
                .await
                .unwrap()
                .status(),
            StatusCode::CREATED
        );
        state
            .set_friend_grants(vec![friend_grant(2, "new-grant", 1, now)])
            .await
            .unwrap();
        let new = b"new grant claim";
        assert_eq!(
            app.clone()
                .oneshot(upload_request(2, new, now))
                .await
                .unwrap()
                .status(),
            StatusCode::CREATED
        );
        let listed = listed_classes(&app, 2, now).await;
        assert_eq!(listed.len(), 1);
        assert!(listed.contains_key(&hex::encode(Sha256::digest(new))));
        // A cursor outside this grant must not leak its catalogue position.
        let request = Request::builder()
            .uri(format!(
                "/list/{}?cursor={}",
                pubkey_for(2),
                hex::encode(Sha256::digest(old))
            ))
            .header(
                AUTHORIZATION,
                operation_authorization_for(2, None, now, "list"),
            )
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.oneshot(request).await.unwrap().status(),
            StatusCode::BAD_REQUEST
        );
    }

    fn tier_of(store: &Store, hash: &str) -> RetentionTier {
        store.get(hash).unwrap().unwrap().retention_tier
    }

    fn open_store_with_quota(directory: &tempfile::TempDir, quota_bytes: u64) -> Store {
        Store::open(crate::store::StoreConfig {
            root: directory.path().join("data"),
            quota_bytes,
            max_blob_bytes: 4096,
        })
        .unwrap()
    }

    /// Stores a guest claim directly against the store, bypassing HTTP:
    /// guest admission is mirror-only (BUD-04), so this is the plain way to
    /// give a test a guest blob to evict.
    fn store_guest_claim(store: &Store, bytes: &[u8], signer: &str) -> String {
        let hash = hex::encode(Sha256::digest(bytes));
        match store
            .begin_claimed_upload(
                &hash,
                bytes.len() as u64,
                ClaimSpec {
                    signer_pubkey: signer.to_owned(),
                    retention_tier: RetentionTier::Guest,
                    declared_type: "text/plain".to_owned(),
                    grant_id: None,
                    claim_expires_at: None,
                    byte_limit: None,
                    class: None,
                },
            )
            .unwrap()
        {
            UploadStart::Existing(_) => {}
            UploadStart::Reserved(reservation) => {
                std::fs::write(reservation.temp_path(), bytes).unwrap();
                reservation.commit(&hash, bytes.len() as u64).unwrap();
            }
        }
        hash
    }

    #[tokio::test]
    async fn a_runtime_owner_key_promotes_a_later_upload() {
        let directory = tempfile::tempdir().unwrap();
        let store = open_store(&directory);
        let state = AppState::new(store.clone(), test_config()).unwrap();
        let app = router(state.clone());
        let now = unix_time();
        let bytes = b"bytes signed by a keeper key added after start-up";
        let hash = hex::encode(Sha256::digest(bytes));

        // Unknown at construction: the write is refused.
        let response = app
            .clone()
            .oneshot(upload_request(2, bytes, now))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        state
            .set_owner_keys(vec![pubkey_for(1), pubkey_for(2)])
            .await
            .unwrap();

        let response = app
            .clone()
            .oneshot(upload_request(2, bytes, now))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        assert_eq!(tier_of(&store, &hash), RetentionTier::Owner);
    }

    #[tokio::test]
    async fn removing_an_owner_key_demotes_its_claims_at_the_boundary() {
        let directory = tempfile::tempdir().unwrap();
        let store = open_store(&directory);
        let mut config = test_config();
        config.allowed_pubkeys.push(pubkey_for(2));
        let state = AppState::new(store.clone(), config).unwrap();
        let app = router(state.clone());
        let now = unix_time();
        let bytes = b"bytes that outlive the key that claimed them";
        let hash = hex::encode(Sha256::digest(bytes));

        let response = app
            .clone()
            .oneshot(upload_request(2, bytes, now))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        assert_eq!(tier_of(&store, &hash), RetentionTier::Owner);

        state.set_owner_keys(vec![pubkey_for(1)]).await.unwrap();

        // Removal demotes; the bytes stay, exactly as a configuration change does.
        assert_eq!(tier_of(&store, &hash), RetentionTier::Guest);
        assert!(store.get(&hash).unwrap().unwrap().opaque);
    }

    #[tokio::test]
    async fn revoking_one_issuers_grants_is_a_set_friend_grants_call() {
        let directory = tempfile::tempdir().unwrap();
        let store = open_store(&directory);
        let now = unix_time();
        let mut config = test_config();
        let revoked = friend_grant(2, "invite-from-the-keeper", 1, now);
        let kept = friend_grant(3, "invite-from-another-keeper", 4, now);
        config.friend_grants = vec![revoked, kept.clone()];
        let state = AppState::new(store.clone(), config).unwrap();
        let app = router(state.clone());

        let revoked_bytes = b"sheltered under the keeper's own invite";
        let revoked_hash = hex::encode(Sha256::digest(revoked_bytes));
        let kept_bytes = b"sheltered under a different issuer's invite";
        let kept_hash = hex::encode(Sha256::digest(kept_bytes));
        for (secret, bytes) in [
            (2_u64, revoked_bytes.as_slice()),
            (3, kept_bytes.as_slice()),
        ] {
            let response = app
                .clone()
                .oneshot(upload_request(secret, bytes, now))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::CREATED);
        }
        assert_eq!(tier_of(&store, &revoked_hash), RetentionTier::Friend);
        assert_eq!(tier_of(&store, &kept_hash), RetentionTier::Friend);

        // Revoking every grant issued by key 1 is one set_friend_grants call.
        state.set_friend_grants(vec![kept]).await.unwrap();

        assert_eq!(tier_of(&store, &revoked_hash), RetentionTier::Guest);
        assert_eq!(tier_of(&store, &kept_hash), RetentionTier::Friend);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_policy_change_waits_for_an_in_flight_upload() {
        use std::time::Duration;

        let directory = tempfile::tempdir().unwrap();
        let store = open_store(&directory);
        let state = AppState::new(store.clone(), test_config()).unwrap();
        let app = router(state.clone());
        let now = unix_time();

        let head = Bytes::from_static(b"the first chunk, then the stream stalls; ");
        let tail = Bytes::from_static(b"and the last chunk arrives at our leisure");
        let bytes = [head.as_ref(), tail.as_ref()].concat();
        let hash = hex::encode(Sha256::digest(&bytes));
        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let body = futures_util::stream::once(async move { Ok::<Bytes, std::io::Error>(head) })
            .chain(futures_util::stream::once(async move {
                // Polled only once the handler holds its write permit and has
                // written the first chunk: the upload is now mid-stream.
                let _ = started_tx.send(());
                let _ = release_rx.await;
                Ok(tail)
            }));
        let request = Request::builder()
            .method(Method::PUT)
            .uri("/upload")
            .header(CONTENT_TYPE, "text/plain")
            .header(CONTENT_LENGTH, bytes.len())
            .header(&X_SHA_256, &hash)
            .header(
                AUTHORIZATION,
                operation_authorization_for(1, Some(&hash), now, "upload"),
            )
            .body(Body::from_stream(body))
            .unwrap();
        let streaming = app.clone();
        let upload = tokio::spawn(async move { streaming.oneshot(request).await.unwrap() });
        started_rx.await.unwrap();

        let policy_state = state.clone();
        let mut policy_change = tokio::spawn(async move {
            policy_state
                .set_owner_keys(vec![pubkey_for(1), pubkey_for(2)])
                .await
        });
        // The reconcile boundary is never crossed while a write is in flight.
        assert!(
            tokio::time::timeout(Duration::from_millis(200), &mut policy_change)
                .await
                .is_err()
        );

        // Nor can a new write start: the waiting boundary holds every permit
        // a release could hand out, so the second upload is shed, not admitted
        // under a policy that is halfway through changing.
        let response = app
            .clone()
            .oneshot(upload_request(
                1,
                b"a write that arrives at the boundary",
                now,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);

        release_tx.send(()).unwrap();
        let response = upload.await.unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        policy_change.await.unwrap().unwrap();

        // The in-flight upload kept the tier decided when it started.
        assert_eq!(tier_of(&store, &hash), RetentionTier::Owner);
        let descriptor: serde_json::Value =
            serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(descriptor["type"], "text/plain");
    }

    #[tokio::test]
    async fn set_quota_raises_the_quota_and_the_marks_follow() {
        // Under quota 100 (low 10, high 20) a 15-byte guest sitting next to
        // an 80-byte owner write leaves only 5 bytes free — below the low
        // watermark — so the reservation path evicts the guest to buy back
        // headroom. Raising the quota first moves the marks up with it: the
        // same owner write no longer needs the guest's space, and the guest
        // survives. The marks are private, so this is the only way to show
        // they moved.
        async fn evicts_guest_for_owner_upload(raise_to: Option<u64>) -> bool {
            let directory = tempfile::tempdir().unwrap();
            let store = open_store_with_quota(&directory, 100);
            let state = AppState::new(store.clone(), test_config()).unwrap();
            let guest_hash = store_guest_claim(&store, &[b'g'; 15], &pubkey_for(9));
            if let Some(new_quota) = raise_to {
                state.set_quota(new_quota).await.unwrap();
                assert_eq!(store.stats().unwrap().quota_bytes, new_quota);
            }
            let app = router(state);
            let now = unix_time();
            let response = app
                .oneshot(upload_request(1, &[b'o'; 80], now))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::CREATED);
            store.get(&guest_hash).unwrap().is_none()
        }

        assert!(evicts_guest_for_owner_upload(None).await);
        assert!(!evicts_guest_for_owner_upload(Some(1000)).await);
    }

    #[tokio::test]
    async fn set_quota_below_usage_is_refused_with_the_numbers_and_changes_nothing() {
        let directory = tempfile::tempdir().unwrap();
        let store = open_store_with_quota(&directory, 1000);
        let state = AppState::new(store.clone(), test_config()).unwrap();
        let app = router(state.clone());
        let now = unix_time();

        let bytes = b"owner bytes that count toward usage";
        let hash = hex::encode(Sha256::digest(bytes));
        let response = app.oneshot(upload_request(1, bytes, now)).await.unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let used = store.stats().unwrap().bytes;
        assert_eq!(used, bytes.len() as u64);

        let result = state.set_quota(used - 1).await;
        assert!(matches!(
            result,
            Err(BlossomConfigError::QuotaBelowUsage { requested, used: reported })
                if requested == used - 1 && reported == used
        ));

        // Nothing moved: the quota and the blob are exactly as they were.
        assert_eq!(store.stats().unwrap().quota_bytes, 1000);
        assert!(store.get(&hash).unwrap().is_some());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn set_quota_applies_only_at_the_boundary() {
        use std::time::Duration;

        let directory = tempfile::tempdir().unwrap();
        let store = open_store_with_quota(&directory, 1000);
        let state = AppState::new(store.clone(), test_config()).unwrap();
        let app = router(state.clone());
        let now = unix_time();

        let head = Bytes::from(vec![b'h'; 90]);
        let tail = Bytes::from(vec![b't'; 60]);
        let bytes = [head.as_ref(), tail.as_ref()].concat();
        let hash = hex::encode(Sha256::digest(&bytes));
        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let body = futures_util::stream::once(async move { Ok::<Bytes, std::io::Error>(head) })
            .chain(futures_util::stream::once(async move {
                // Polled only once the handler holds its write permit and
                // has already reserved space under today's quota.
                let _ = started_tx.send(());
                let _ = release_rx.await;
                Ok(tail)
            }));
        let request = Request::builder()
            .method(Method::PUT)
            .uri("/upload")
            .header(CONTENT_TYPE, "text/plain")
            .header(CONTENT_LENGTH, bytes.len())
            .header(&X_SHA_256, &hash)
            .header(
                AUTHORIZATION,
                operation_authorization_for(1, Some(&hash), now, "upload"),
            )
            .body(Body::from_stream(body))
            .unwrap();
        let streaming = app.clone();
        let upload = tokio::spawn(async move { streaming.oneshot(request).await.unwrap() });
        started_rx.await.unwrap();

        let quota_state = state.clone();
        let mut quota_change = tokio::spawn(async move { quota_state.set_quota(100).await });
        // The reconcile boundary is never crossed while a write is in flight.
        assert!(
            tokio::time::timeout(Duration::from_millis(200), &mut quota_change)
                .await
                .is_err()
        );

        // Nor can a new write start: the waiting boundary holds every permit
        // a release could hand out.
        let response = app
            .clone()
            .oneshot(upload_request(
                1,
                b"a write that arrives at the boundary",
                now,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);

        release_tx.send(()).unwrap();
        let response = upload.await.unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);

        // The reservation was judged under the quota live when it began
        // (1000), not the 100 requested while it streamed: it completed
        // regardless. The pending reduction is only now seen at the
        // boundary, and refused, because the 150 bytes it left behind
        // count as usage the moment it is judged.
        assert!(matches!(
            quota_change.await.unwrap(),
            Err(BlossomConfigError::QuotaBelowUsage {
                requested: 100,
                used: 150
            })
        ));
        assert_eq!(store.stats().unwrap().quota_bytes, 1000);
    }

    #[tokio::test]
    async fn shrinking_a_pool_evicts_guest_at_the_boundary() {
        let directory = tempfile::tempdir().unwrap();
        let store = open_store_with_quota(&directory, 1000);
        let state = AppState::new(store.clone(), test_config()).unwrap();
        let app = router(state.clone());
        let now = unix_time();

        let guest_hash = store_guest_claim(&store, &[b'g'; 300], &pubkey_for(9));
        let owner_bytes = [b'o'; 50];
        let owner_hash = hex::encode(Sha256::digest(owner_bytes));
        let response = app
            .clone()
            .oneshot(upload_request(1, &owner_bytes, now))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);

        // 360 still covers the 350 bytes held, so the reduction itself is
        // accepted; its low watermark (36) leaves only 10 bytes free,
        // though, so the guest is reclaimed at this same boundary rather
        // than mid-stream at the next write.
        state.set_quota(360).await.unwrap();

        assert!(store.get(&guest_hash).unwrap().is_none());
        assert_eq!(tier_of(&store, &owner_hash), RetentionTier::Owner);
        let stats = store.stats().unwrap();
        assert_eq!(stats.quota_bytes, 360);
        assert_eq!(stats.bytes, 50);
    }

    #[tokio::test]
    async fn an_invalid_quota_is_rejected_like_construction() {
        let directory = tempfile::tempdir().unwrap();
        let store = open_store_with_quota(&directory, 1000);
        let state = AppState::new(store.clone(), test_config()).unwrap();

        assert!(matches!(
            state.set_quota(1).await,
            Err(BlossomConfigError::Storage(StoreError::InvalidWatermarks))
        ));
        assert!(matches!(
            state.set_quota(i64::MAX as u64 + 1).await,
            Err(BlossomConfigError::Storage(StoreError::IntegerRange))
        ));

        // Nothing moved: the original quota still governs admission.
        assert_eq!(store.stats().unwrap().quota_bytes, 1000);
    }

    #[tokio::test]
    async fn an_invalid_runtime_policy_is_refused_and_leaves_the_live_policy_untouched() {
        let directory = tempfile::tempdir().unwrap();
        let store = open_store(&directory);
        let now = unix_time();
        let mut config = test_config();
        config.friend_grants = vec![friend_grant(3, "invite-a", 1, now)];
        let state = AppState::new(store.clone(), config).unwrap();
        let app = router(state.clone());

        assert!(matches!(
            state.set_owner_keys(vec!["not-a-public-key".into()]).await,
            Err(BlossomConfigError::InvalidWriterPubkey)
        ));
        // A key cannot be an owner and hold a friend grant at once, exactly as
        // at construction, so promoting a friend is two ordered calls.
        assert!(matches!(
            state
                .set_owner_keys(vec![pubkey_for(1), pubkey_for(3)])
                .await,
            Err(BlossomConfigError::InvalidFriendGrant)
        ));
        assert!(matches!(
            state
                .set_friend_grants(vec![FriendGrant {
                    byte_limit: 0,
                    ..friend_grant(2, "invite-b", 1, now)
                }])
                .await,
            Err(BlossomConfigError::InvalidFriendGrant)
        ));
        assert!(matches!(
            state
                .set_friend_grants(vec![FriendGrant {
                    issuer: Some("not-a-public-key".into()),
                    ..friend_grant(2, "invite-b", 1, now)
                }])
                .await,
            Err(BlossomConfigError::InvalidFriendGrant)
        ));

        // Nothing moved: the configured owner still writes, key 2 still cannot,
        // and the untouched grant still admits key 3.
        let response = app
            .clone()
            .oneshot(upload_request(1, b"owner bytes", now))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let response = app
            .clone()
            .oneshot(upload_request(2, b"stranger bytes", now))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let friend_bytes = b"invited bytes";
        let response = app
            .clone()
            .oneshot(upload_request(3, friend_bytes, now))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        assert_eq!(
            tier_of(&store, &hex::encode(Sha256::digest(friend_bytes))),
            RetentionTier::Friend
        );
    }

    #[tokio::test]
    async fn an_upload_class_tag_round_trips_into_list_descriptors() {
        let directory = tempfile::tempdir().unwrap();
        let store = open_store(&directory);
        let app = router(AppState::new(store.clone(), test_config()).unwrap());
        let now = unix_time();

        let classed = b"a copy the shell calls vital";
        let plain = b"a copy the shell says nothing about";
        let shouty = b"a copy with a class outside the bound";
        let doubled = b"a copy with two class tags";
        for (bytes, classes) in [
            (classed.as_slice(), ["vital"].as_slice()),
            (plain.as_slice(), [].as_slice()),
            (shouty.as_slice(), ["VITAL"].as_slice()),
            (doubled.as_slice(), ["vital", "working"].as_slice()),
        ] {
            let response = app
                .clone()
                .oneshot(classed_upload_request(1, bytes, now, classes))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::CREATED);
        }

        let hash_of = |bytes: &[u8]| hex::encode(Sha256::digest(bytes));
        let listed = listed_classes(&app, 1, now).await;
        assert_eq!(listed[&hash_of(classed)], serde_json::json!("vital"));
        assert_eq!(listed[&hash_of(plain)], serde_json::Value::Null);
        // Out of bounds and ambiguous both read as absent, never as an error.
        assert_eq!(listed[&hash_of(shouty)], serde_json::Value::Null);
        assert_eq!(listed[&hash_of(doubled)], serde_json::Value::Null);

        // Two uploads that differ only in their class are the same to the core.
        for bytes in [classed.as_slice(), plain.as_slice()] {
            assert_eq!(tier_of(&store, &hash_of(bytes)), RetentionTier::Owner);
        }

        // And nothing about a class reaches a reader.
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/{}", hash_of(classed)))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        for (name, value) in response.headers() {
            assert!(!name.as_str().contains("class"), "{name} names a class");
            assert!(
                !value.to_str().unwrap_or_default().contains("vital"),
                "{name} carries a class"
            );
        }
    }

    #[tokio::test]
    async fn a_mirror_carries_the_class_from_its_authorising_event() {
        let directory = tempfile::tempdir().unwrap();
        let bytes = b"bytes pulled in under a named class";
        let hash = hex::encode(Sha256::digest(bytes));
        let state = AppState::with_fetcher(
            open_store(&directory),
            test_config(),
            FakeFetcher::serving(bytes),
        )
        .unwrap();
        let app = router(state);
        let now = unix_time();

        let request = Request::builder()
            .method(Method::PUT)
            .uri("/mirror")
            .header(CONTENT_TYPE, "application/json")
            .header(
                AUTHORIZATION,
                classed_authorization(1, Some(&hash), now, "upload", &["circle"]),
            )
            .body(Body::from(format!(
                r#"{{"url":"https://origin.example/{hash}"}}"#
            )))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let descriptor: serde_json::Value =
            serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(descriptor["class"], "circle");
        assert_eq!(listed_classes(&app, 1, now).await[&hash], "circle");
    }

    #[test]
    fn explicit_fetcher_and_mirror_proxy_cannot_both_be_configured() {
        let directory = tempfile::tempdir().unwrap();
        let config = BlossomConfig {
            mirror_proxy: Some(Url::parse("socks5h://127.0.0.1:39050").unwrap()),
            ..test_config()
        };
        let result = AppState::with_fetcher(
            open_store(&directory),
            config,
            FakeFetcher::with(FakeOutcome::Unreachable),
        );
        assert!(matches!(
            result,
            Err(BlossomConfigError::ConflictingFetcher)
        ));
    }
}
