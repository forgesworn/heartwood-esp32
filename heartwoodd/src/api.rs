// heartwoodd/src/api.rs
//
// HTTP management API for Sapwood. Runs alongside the relay event loop.
// All signing operations are delegated to the SigningBackend abstraction,
// which handles both Hard (ESP32 serial) and Soft (local keyfile) modes.

use std::sync::Arc;
use std::time::Instant;

use axum::extract::{Path, Query, State};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::http::{header, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use zeroize::Zeroize;

use crate::backend::serial::SerialBackend;
use crate::backend::{BackendError, SignerInfo, SigningBackend, Tier};

// ---------------------------------------------------------------------------
// Shared state
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct AppState {
    pub backend: Arc<dyn SigningBackend>,
    pub daemon_info: Arc<DaemonInfo>,
    pub log_tx: broadcast::Sender<String>,
    /// Optional bearer token. When Some, protected /api/* routes require
    /// `Authorization: Bearer <token>`. When None, the API is open.
    pub api_token: Option<Arc<String>>,
    /// Path to the backup file (e.g. /var/lib/heartwood/backup.json).
    pub backup_path: std::path::PathBuf,
    /// Path to the passphrase file (e.g. /var/lib/heartwood/backup-passphrase.json).
    pub passphrase_path: std::path::PathBuf,
    /// Path to the vault key file (e.g. /var/lib/heartwood/vault.key).
    pub vault_key_path: std::path::PathBuf,
}

pub struct DaemonInfo {
    pub tier: Tier,
    pub relays: Vec<String>,
    pub start_time: Instant,
}

// ---------------------------------------------------------------------------
// Response types
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct StatusResponse {
    masters: serde_json::Value,
    daemon: DaemonInfoResponse,
    #[serde(skip_serializing_if = "Option::is_none")]
    signer: Option<SignerInfo>,
}

#[derive(Serialize)]
struct DaemonInfoResponse {
    tier: String,
    relays: Vec<String>,
    uptime_secs: u64,
}

#[derive(Serialize)]
struct OkResponse {
    ok: bool,
}

#[derive(Serialize)]
struct ErrorResponse {
    error: String,
}

#[derive(Debug, Deserialize)]
struct CreateSlotBody {
    label: String,
}

/// Deserialise an optional field while preserving explicit JSON `null`
/// (`Some(None)`) vs field omission (`None`).
fn deserialize_optional_nullable<'de, D>(
    deserializer: D,
) -> Result<Option<Option<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Some(Option::<String>::deserialize(deserializer)?))
}

fn serialize_optional_nullable<S>(
    value: &Option<Option<String>>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    match value {
        Some(Some(s)) => serializer.serialize_str(s),
        _ => serializer.serialize_none(),
    }
}

/// The fields a slot update may change. Absent fields stay out of the patch
/// (not `null`): the board names every field present on its approval card.
#[derive(Debug, Serialize, Deserialize)]
struct UpdateSlotBody {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    allowed_methods: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    allowed_kinds: Option<Vec<u64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    auto_approve: Option<bool>,
    /// x-only hex pubkey of an existing persona on this master to bind the
    /// slot to (Hard mode only; `/api/slots/{master}/{index}/uri` still emits
    /// the master `bunker://` URI). Explicit `null` or malformed values are
    /// refused rather than dropped silently.
    #[serde(
        default,
        deserialize_with = "deserialize_optional_nullable",
        serialize_with = "serialize_optional_nullable",
        skip_serializing_if = "Option::is_none"
    )]
    bound_identity: Option<Option<String>>,
}

impl UpdateSlotBody {
    /// Check and canonicalise the fields the board would otherwise drop
    /// without saying so.
    fn checked(mut self) -> Result<Self, &'static str> {
        match self.bound_identity.as_mut() {
            Some(None) => return Err("clearing bound_identity is not supported"),
            Some(Some(id)) => {
                if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err("bound_identity must be 64 hex characters");
                }
                id.make_ascii_lowercase();
            }
            None => {}
        }
        Ok(self)
    }
}

#[derive(Deserialize)]
struct UnlockBody {
    passphrase: String,
}

#[derive(Deserialize)]
struct CreateMasterBody {
    label: String,
    /// Recovery-phrase length for on-device generation: 12 (default) or 24.
    /// Ignored in Soft mode (soft masters are raw secrets, phraseless).
    words: Option<u8>,
}

#[derive(Deserialize)]
struct ApprovalAction {
    action: String,
}

#[derive(Deserialize)]
struct ChangePassphraseBody {
    /// Required when changing an existing passphrase; omitted on initial set
    /// (none yet, or only the old default).
    old_passphrase: Option<String>,
    new_passphrase: String,
}

// ---------------------------------------------------------------------------
// Error helpers
// ---------------------------------------------------------------------------

fn api_err(code: StatusCode, msg: impl Into<String>) -> Response {
    (code, Json(ErrorResponse { error: msg.into() })).into_response()
}

/// Await a `spawn_blocking` backend call, mapping a `JoinError` (the backend
/// panicked) to a 500 instead of panicking the request handler and resetting
/// the connection (HD-L5).
async fn join_backend<T>(
    handle: tokio::task::JoinHandle<Result<T, BackendError>>,
) -> Result<T, BackendError> {
    handle
        .await
        .unwrap_or_else(|e| Err(BackendError::Internal(format!("backend task failed: {e}"))))
}

/// Constant-time comparison of a bearer token, shared by the `Authorization`
/// header middleware and the `/api/logs` WebSocket query-param path (HD-M2),
/// and of the backup passphrase.
fn token_matches(expected: &str, presented: &str) -> bool {
    let expected_bytes = expected.as_bytes();
    let presented_bytes = presented.as_bytes();
    if expected_bytes.len() != presented_bytes.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in expected_bytes.iter().zip(presented_bytes.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn backend_to_http(err: BackendError) -> Response {
    match err {
        BackendError::NotSupported => {
            api_err(StatusCode::NOT_FOUND, "not supported in this tier")
        }
        BackendError::Locked => {
            api_err(StatusCode::SERVICE_UNAVAILABLE, "daemon is locked -- unlock via Sapwood")
        }
        BackendError::DeviceBusy => {
            api_err(StatusCode::LOCKED, "device busy -- signing in progress")
        }
        BackendError::DeviceTimeout => {
            api_err(StatusCode::GATEWAY_TIMEOUT, "device did not respond")
        }
        BackendError::DeviceSessionLost => {
            api_err(
                StatusCode::SERVICE_UNAVAILABLE,
                "device serial session is out of sync after a timeout; restart heartwoodd to reconnect",
            )
        }
        // `reconnecting` tells a manager that waiting is enough.
        BackendError::DeviceReconnecting => {
            let error = err.to_string();
            (StatusCode::SERVICE_UNAVAILABLE, Json(serde_json::json!({"error": error, "reconnecting": true})))
                .into_response()
        }
        BackendError::DeviceRefusesBridge => {
            api_err(StatusCode::SERVICE_UNAVAILABLE, err.to_string())
        }
        BackendError::Denied => {
            api_err(StatusCode::FORBIDDEN, "request denied")
        }
        BackendError::UserCancelled => {
            api_err(StatusCode::CONFLICT, "user did not confirm the operation")
        }
        BackendError::PendingApproval(id) => {
            (StatusCode::ACCEPTED, Json(serde_json::json!({"pending_approval": id}))).into_response()
        }
        BackendError::RequestTooLarge { bytes, limit } => {
            // 413 rather than 500: the daemon and the signer are both fine,
            // the caller sent something too big. Include both numbers so the
            // client can say how much to trim rather than guess.
            (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(serde_json::json!({
                    "error": format!("request is {bytes} bytes; this signer accepts at most {limit}"),
                    "bytes": bytes,
                    "limit": limit,
                })),
            )
                .into_response()
        }
        // 422 rather than 500: the daemon and the signer are both fine, the
        // signer refused this request and said why, word for word.
        BackendError::Refused(reason) => {
            api_err(StatusCode::UNPROCESSABLE_ENTITY, reason)
        }
        BackendError::Internal(msg) => {
            api_err(StatusCode::INTERNAL_SERVER_ERROR, msg)
        }
    }
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// Public: basic daemon info without secrets (tier, locked state, relays, uptime).
async fn get_info(State(state): State<AppState>) -> Response {
    let info = &state.daemon_info;
    Json(serde_json::json!({
        "tier": info.tier.to_string(),
        "locked": state.backend.is_locked(),
        "relays": info.relays,
        "uptime_secs": info.start_time.elapsed().as_secs(),
    })).into_response()
}

/// Protected: list all provisioned masters and daemon summary.
async fn get_status(State(state): State<AppState>) -> Response {
    let result = join_backend(tokio::task::spawn_blocking(move || {
        state.backend.list_masters().map(|masters| {
            let info = &state.daemon_info;
            Json(StatusResponse {
                masters: serde_json::Value::Array(masters),
                daemon: DaemonInfoResponse {
                    tier: info.tier.to_string(),
                    relays: info.relays.clone(),
                    uptime_secs: info.start_time.elapsed().as_secs(),
                },
                signer: state.backend.signer_info(),
            }).into_response()
        })
    })).await;

    match result {
        Ok(resp) => resp,
        Err(e) => backend_to_http(e),
    }
}

/// Protected: unlock the backend with a passphrase (Soft mode only).
async fn post_unlock(State(state): State<AppState>, Json(body): Json<UnlockBody>) -> Response {
    let result = join_backend(tokio::task::spawn_blocking(move || {
        state.backend.unlock(&body.passphrase)
    })).await;

    match result {
        Ok(()) => Json(serde_json::json!({"ok": true})).into_response(),
        Err(e) => backend_to_http(e),
    }
}

/// Protected: lock the backend, clearing in-memory key material.
async fn post_lock(State(state): State<AppState>) -> Response {
    match state.backend.lock() {
        Ok(()) => Json(serde_json::json!({"ok": true})).into_response(),
        Err(e) => backend_to_http(e),
    }
}

/// Protected: create a new master (Soft mode only).
async fn create_master(State(state): State<AppState>, Json(body): Json<CreateMasterBody>) -> Response {
    let words = body.words.unwrap_or(12);
    if !matches!(words, 12 | 24) {
        return api_err(StatusCode::BAD_REQUEST, "words must be 12 or 24");
    }
    let result = join_backend(tokio::task::spawn_blocking(move || {
        state.backend.create_master(&body.label, words)
    })).await;

    match result {
        Ok(master) => (StatusCode::CREATED, Json(master)).into_response(),
        Err(e) => backend_to_http(e),
    }
}

/// Protected: remove a master identity by slot. Hard mode requires physical
/// button confirmation on the device (and the device reboots afterwards);
/// Soft mode removes it from the encrypted keystore.
async fn delete_master(State(state): State<AppState>, Path(slot): Path<u8>) -> Response {
    let result = join_backend(tokio::task::spawn_blocking(move || {
        state.backend.remove_master(slot)
    })).await;

    match result {
        Ok(()) => Json(OkResponse { ok: true }).into_response(),
        Err(e) => backend_to_http(e),
    }
}

/// Protected: list all connection slots for a master.
async fn get_slots(State(state): State<AppState>, Path(master): Path<u8>) -> Response {
    let result = join_backend(tokio::task::spawn_blocking(move || {
        state.backend.list_slots(master)
    })).await;

    match result {
        Ok(slots) => {
            (StatusCode::OK, [(header::CONTENT_TYPE, "application/json")],
                serde_json::to_vec(&slots).unwrap_or_default()).into_response()
        }
        Err(e) => backend_to_http(e),
    }
}

/// Protected: create a new connection slot for a master.
async fn create_slot(
    State(state): State<AppState>,
    Path(master): Path<u8>,
    Json(body): Json<CreateSlotBody>,
) -> Response {
    let snapshot_state = state.clone();
    let result = join_backend(tokio::task::spawn_blocking(move || {
        state.backend.create_slot(master, &body.label)
    })).await;

    match result {
        Ok(slot) => {
            trigger_auto_snapshot(snapshot_state);
            (StatusCode::CREATED, [(header::CONTENT_TYPE, "application/json")],
                serde_json::to_vec(&slot).unwrap_or_default()).into_response()
        }
        Err(e) => backend_to_http(e),
    }
}

/// Protected: update label and/or policy fields of an existing connection slot.
async fn update_slot(
    State(state): State<AppState>,
    Path((master, index)): Path<(u8, u8)>,
    Json(body): Json<UpdateSlotBody>,
) -> Response {
    let body = match body.checked() {
        Ok(body) => body,
        Err(why) => return api_err(StatusCode::BAD_REQUEST, why),
    };
    let snapshot_state = state.clone();
    let result = join_backend(tokio::task::spawn_blocking(move || {
        let patch = serde_json::to_value(&body).unwrap_or(serde_json::Value::Object(Default::default()));
        state.backend.update_slot(master, index, patch)
    })).await;

    match result {
        Ok(slot) => {
            trigger_auto_snapshot(snapshot_state);
            (StatusCode::OK, [(header::CONTENT_TYPE, "application/json")],
                serde_json::to_vec(&slot).unwrap_or_default()).into_response()
        }
        Err(e) => backend_to_http(e),
    }
}

/// Protected: revoke (delete) a connection slot.
async fn delete_slot(
    State(state): State<AppState>,
    Path((master, index)): Path<(u8, u8)>,
) -> Response {
    let snapshot_state = state.clone();
    let result = join_backend(tokio::task::spawn_blocking(move || {
        state.backend.revoke_slot(master, index)
    })).await;

    match result {
        Ok(slot) => {
            trigger_auto_snapshot(snapshot_state);
            (StatusCode::OK, [(header::CONTENT_TYPE, "application/json")],
                serde_json::to_vec(&slot).unwrap_or_default()).into_response()
        }
        Err(e) => backend_to_http(e),
    }
}

/// Protected: return the full bunker URI for a specific connection slot (including secret).
/// Relay URLs come from the daemon config so the client always has up-to-date relay info.
async fn get_slot_uri(
    State(state): State<AppState>,
    Path((master, index)): Path<(u8, u8)>,
) -> Response {
    let result = join_backend(tokio::task::spawn_blocking(move || {
        let relays = state.daemon_info.relays.clone();
        state.backend.get_slot_uri(master, index, &relays)
    })).await;

    match result {
        Ok(uri) => Json(serde_json::json!({ "bunker_uri": uri })).into_response(),
        Err(e) => backend_to_http(e),
    }
}

/// Protected: list pending approval requests (Soft mode; Hard mode always returns empty).
async fn get_approvals(State(state): State<AppState>) -> Response {
    Json(state.backend.list_approvals()).into_response()
}

/// Protected: approve or deny a pending request.
async fn post_approval(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(body): Json<ApprovalAction>,
) -> Response {
    let result = match body.action.as_str() {
        "approve" => state.backend.approve_request(&id),
        "deny" => state.backend.deny_request(&id),
        _ => return api_err(StatusCode::BAD_REQUEST, "action must be 'approve' or 'deny'"),
    };
    match result {
        Ok(()) => Json(serde_json::json!({"ok": true})).into_response(),
        Err(e) => backend_to_http(e),
    }
}

/// Protected: trigger a factory reset. Requires physical button confirmation on Hard mode.
async fn factory_reset(State(state): State<AppState>) -> Response {
    let result = join_backend(tokio::task::spawn_blocking(move || {
        state.backend.factory_reset()
    })).await;

    match result {
        Ok(()) => Json(OkResponse { ok: true }).into_response(),
        Err(e) => backend_to_http(e),
    }
}

/// Protected: upload new firmware bytes (Hard mode only; Soft mode returns 404).
///
/// An `X-Firmware-Signature` header (128 hex chars — the release's
/// `app-<board>.bin.sig`) is forwarded to the device in OTA_BEGIN;
/// signature-enforcing firmware refuses the update without it. Absent header
/// falls back to the legacy unsigned OTA_BEGIN for pre-signature firmware.
async fn ota_upload(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let firmware = body.to_vec();
    if firmware.is_empty() {
        return api_err(StatusCode::BAD_REQUEST, "empty firmware binary");
    }

    let signature: Option<[u8; 64]> = match headers.get("x-firmware-signature") {
        None => None,
        Some(value) => {
            let hex = match value.to_str() {
                Ok(s) => s.trim(),
                Err(_) => return api_err(StatusCode::BAD_REQUEST, "x-firmware-signature is not ASCII"),
            };
            if hex.len() != 128 {
                return api_err(StatusCode::BAD_REQUEST, "x-firmware-signature must be 128 hex chars");
            }
            let mut sig = [0u8; 64];
            let mut bad = false;
            for (i, byte) in sig.iter_mut().enumerate() {
                match u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16) {
                    Ok(b) => *byte = b,
                    Err(_) => { bad = true; break; }
                }
            }
            if bad {
                return api_err(StatusCode::BAD_REQUEST, "x-firmware-signature is not hex");
            }
            Some(sig)
        }
    };

    let result = join_backend(tokio::task::spawn_blocking(move || {
        state.backend.ota_upload(&firmware, signature.as_ref())
    })).await;

    match result {
        Ok(()) => Json(OkResponse { ok: true }).into_response(),
        Err(e) => backend_to_http(e),
    }
}

// ---------------------------------------------------------------------------
// Vault key (Hard mode at-rest encryption)
// ---------------------------------------------------------------------------

/// Protected: report whether the host holds a vault key file. Device-side
/// locked state is not duplicated here -- Sapwood already sees it via the
/// identities list (PROVISION_LIST rows carry "locked": true).
async fn get_vault_status(State(state): State<AppState>) -> Response {
    Json(serde_json::json!({
        "key_present": state.vault_key_path.exists(),
    }))
    .into_response()
}

/// Protected: enable at-rest vault encryption on the device. Generates the
/// vault key file lazily on first use, then sends VAULT_SET over serial. The
/// device gates the change on a physical button press (up to 30s). Enabling
/// on a device whose seeds are already PIN-encrypted replaces the wrap --
/// that is intended.
async fn post_vault_enable(State(state): State<AppState>) -> Response {
    let result = join_backend(tokio::task::spawn_blocking(move || {
        let mut key = crate::vault::load_or_generate_vault_key(&state.vault_key_path)
            .map_err(BackendError::Internal)?;
        let result = state.backend.vault_enable(&key);
        key.zeroize();
        result
    })).await;

    match result {
        Ok(()) => Json(serde_json::json!({"ok": true})).into_response(),
        Err(e) => backend_to_http(e),
    }
}

/// Protected: disable at-rest vault encryption (VAULT_SET with empty payload),
/// restoring plaintext seeds. Also button-gated on the device.
async fn post_vault_disable(State(state): State<AppState>) -> Response {
    let result = join_backend(tokio::task::spawn_blocking(move || {
        state.backend.vault_disable()
    })).await;

    match result {
        Ok(()) => Json(serde_json::json!({"ok": true})).into_response(),
        Err(e) => backend_to_http(e),
    }
}

/// Protected: return the hex-encoded vault key so the operator can escrow it
/// (password manager). Same bearer-token auth as the rest of the management
/// API -- this endpoint hands out the credential that unlocks the device.
async fn get_vault_export(State(state): State<AppState>) -> Response {
    let result = join_backend(tokio::task::spawn_blocking(move || {
        let mut key = crate::vault::load_vault_key(&state.vault_key_path)
            .map_err(BackendError::Internal)?
            .ok_or_else(|| BackendError::Internal("no vault key stored".to_string()))?;
        let hex = heartwood_common::hex::hex_encode(&key);
        key.zeroize();
        Ok::<_, BackendError>(hex)
    })).await;

    match result {
        Ok(hex) => Json(serde_json::json!({ "vault_key_hex": hex })).into_response(),
        Err(BackendError::Internal(msg)) if msg == "no vault key stored" => {
            api_err(StatusCode::NOT_FOUND, msg)
        }
        Err(e) => backend_to_http(e),
    }
}

/// Protected: restart the daemon process (systemd will restart the service).
async fn daemon_restart() -> Response {
    log::info!("Restart requested via API -- shutting down (systemd will restart)");
    tokio::spawn(async {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        std::process::exit(0);
    });
    Json(OkResponse { ok: true }).into_response()
}

/// Protected: download the latest auto-snapshot backup file.
async fn get_backup(State(state): State<AppState>) -> Response {
    if !state.backup_path.exists() {
        return api_err(StatusCode::NOT_FOUND, "no backup exists yet");
    }
    match std::fs::read(&state.backup_path) {
        Ok(data) => {
            (StatusCode::OK,
             [(header::CONTENT_TYPE, "application/json"),
              (header::CONTENT_DISPOSITION, "attachment; filename=\"heartwood-backup.json\"")],
             data).into_response()
        }
        Err(e) => api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("read backup: {e}")),
    }
}

/// Export a backup from the signer, encrypt it with the stored passphrase and
/// save it, or `None` if no passphrase is set. A board has its owner approve an
/// export, and until then it takes nothing else, so it is not asked for a
/// backup that could not be kept. The passphrase is read again afterwards
/// because it may have been changed while the board was asking, and a restore
/// uses the one stored now.
fn save_backup(state: &AppState) -> Result<Option<crate::backup::BackupEnvelope>, BackendError> {
    let passphrase = || {
        let token = state.api_token.as_deref().map(|s| s.as_str()).unwrap_or("");
        crate::backup::read_passphrase(&state.passphrase_path, token)
            .map_err(|e| BackendError::Internal(format!("read passphrase: {e}")))
    };
    if passphrase()?.is_none() {
        return Ok(None);
    }

    let mut payload = state.backend.backup_export()?;
    payload.created_at = crate::backup::unix_now();

    let Some(passphrase) = passphrase()? else { return Ok(None) };
    let envelope = crate::backup::encrypt_backup(
        &payload,
        &passphrase,
        crate::backup::DEFAULT_M_COST,
        crate::backup::DEFAULT_T_COST,
        crate::backup::DEFAULT_P_COST,
    ).map_err(|e| BackendError::Internal(format!("encrypt backup: {e}")))?;

    crate::backup::write_backup(&state.backup_path, &envelope)
        .map_err(|e| BackendError::Internal(format!("write backup: {e}")))?;
    Ok(Some(envelope))
}

/// Protected: trigger a fresh export, encrypt with the stored passphrase, save to disk, and return.
async fn post_backup_export(State(state): State<AppState>) -> Response {
    let result = join_backend(tokio::task::spawn_blocking(move || {
        let envelope = save_backup(&state)?.ok_or_else(|| BackendError::Internal(
            "no backup passphrase set — set one via PUT /api/backup/passphrase before creating backups".to_string(),
        ))?;
        let json = serde_json::to_vec(&envelope)
            .map_err(|e| BackendError::Internal(format!("serialise envelope: {e}")))?;
        Ok::<_, BackendError>(json)
    })).await;

    match result {
        Ok(data) => {
            (StatusCode::OK,
             [(header::CONTENT_TYPE, "application/json"),
              (header::CONTENT_DISPOSITION, "attachment; filename=\"heartwood-backup.json\"")],
             data).into_response()
        }
        Err(e) => backend_to_http(e),
    }
}

/// `POST /api/backup/import?without_personas=true`: restore the pairings
/// and leave every persona in the file out, the way on after a refusal
/// ending in "restore without personas".
#[derive(Debug, Default, Deserialize)]
struct BackupImportQuery {
    #[serde(default)]
    without_personas: bool,
}

/// Protected: upload an encrypted backup, decrypt it, and import matching masters into the device.
async fn post_backup_import(
    State(state): State<AppState>,
    Query(query): Query<BackupImportQuery>,
    body: axum::body::Bytes,
) -> Response {
    let data = body.to_vec();
    let result = join_backend(tokio::task::spawn_blocking(move || {
        let token = state.api_token.as_deref().map(|s| s.as_str()).unwrap_or("");
        import_backup_file(state.backend.as_ref(), &state.passphrase_path, token, &data, query.without_personas)
    })).await;

    match result {
        Ok(report) => Json(report).into_response(),
        Err(e) => backend_to_http(e),
    }
}

/// The work of `POST /api/backup/import`: decrypt the uploaded file and hand
/// the masters this backend holds to `backup_import`. A file that does not
/// read whole (a slot whose secret or client key is not lowercase 64-hex
/// included) is refused here, before the backend is touched.
///
/// The answer adds, beside `masters`: `personas_left_out`, the readable
/// personas of the matched identities not restored (`without_personas`, or
/// a board or tier that cannot take them); `persona_lists_unreadable`, how
/// many matched identities' persona lists in the file could not be read
/// (never restored, and never counted as zero personas); and
/// `persona_registry_unreadable`, the registry entries the exporting board
/// could not read and so never put in the file. All three are always
/// present. Each row of `masters` carries `persona_count`, the readable
/// personas the file holds for it, or `null` with `personas_unreadable:
/// true` when its list could not be read.
pub(crate) fn import_backup_file(
    backend: &dyn SigningBackend,
    passphrase_path: &std::path::Path,
    token: &str,
    data: &[u8],
    without_personas: bool,
) -> Result<serde_json::Value, BackendError> {
    {
        let envelope: crate::backup::BackupEnvelope = serde_json::from_slice(data)
            .map_err(|e| BackendError::Internal(format!("parse backup: {e}")))?;

        let passphrase = crate::backup::read_passphrase(passphrase_path, token)
            .map_err(|e| BackendError::Internal(format!("read passphrase: {e}")))?;

        let payload = match &passphrase {
            Some(passphrase) => crate::backup::decrypt_backup(&envelope, passphrase),
            // It may be from before its owner had to set one.
            None => crate::backup::decrypt_backup(&envelope, crate::backup::OLD_DEFAULT_PASSPHRASE).map_err(|e| {
                format!("no backup passphrase set: set the one this backup was made with via PUT /api/backup/passphrase ({e})")
            }),
        }
        .map_err(BackendError::Internal)?;

        // Match backup masters against device masters.
        let device_masters = backend.list_masters()?;
        let mut matched_payload = payload.clone();
        let mut match_report = Vec::new();

        let held = device_master_keys(&device_masters);
        let mut lists_unreadable = 0;
        matched_payload.masters.retain(|bm| {
            let matched = held.iter().any(|k| *k == bm.pubkey);
            let unreadable = matches!(bm.personas, Some(heartwood_common::backup::PersonaList::Unreadable));
            if matched && unreadable {
                lists_unreadable += 1;
            }
            let mut row = serde_json::json!({
                "slot": bm.slot,
                "label": bm.label,
                "matched": matched,
                "slot_count": bm.connection_slots.len(),
                "persona_count": if unreadable {
                    serde_json::Value::Null
                } else {
                    serde_json::json!(bm.personas.as_ref().map_or(0, |list| list.entries().len()))
                },
            });
            if unreadable {
                row["personas_unreadable"] = serde_json::json!(true);
            }
            match_report.push(row);
            matched
        });
        let unreadable = payload.persona_registry_unreadable;
        let mut asked_without = 0;
        if without_personas {
            let (bare, dropped) = matched_payload.without_personas();
            matched_payload = bare;
            asked_without = dropped;
        }

        let report = backend.backup_import(&matched_payload)?;

        Ok::<_, BackendError>(serde_json::json!({
            "ok": true,
            "masters": match_report,
            "personas_left_out": asked_without + report.personas_left_out,
            "persona_lists_unreadable": lists_unreadable,
            "persona_registry_unreadable": unreadable,
        }))
    }
}

/// The lowercase hex x-only keys of the masters `list_masters` names. Soft
/// mode's rows carry `pubkey`; Hard mode's (PROVISION_LIST, the board's
/// answer) carry only `npub`, and list personas too, which are never a
/// backup's identity. Matching on `pubkey` alone matched nothing in Hard
/// mode, so every import reached the board as "nothing to restore".
fn device_master_keys(rows: &[serde_json::Value]) -> Vec<String> {
    rows.iter()
        .filter(|row| row.get("persona").and_then(|v| v.as_bool()) != Some(true))
        .filter_map(|row| match row.get("pubkey").and_then(|v| v.as_str()) {
            Some(hex) => Some(hex.to_ascii_lowercase()),
            None => row
                .get("npub")
                .and_then(|v| v.as_str())
                .and_then(heartwood_common::encoding::decode_npub)
                .map(|k| heartwood_common::hex::hex_encode(&k)),
        })
        .collect()
}

/// Protected: whether a passphrase is set, without which no backup is made, and
/// when the last one was, without decrypting it. Having none is not an error,
/// because a manager asks every few seconds.
async fn get_backup_status(State(state): State<AppState>) -> Response {
    let token = state.api_token.as_deref().map(|s| s.as_str()).unwrap_or("");
    let last = crate::backup::backup_status(&state.backup_path);
    Json(serde_json::json!({
        "passphrase_state": crate::backup::passphrase_state(&state.passphrase_path, token),
        "version": last.as_ref().map(|backup| backup.version),
        "last_modified": last.as_ref().map(|backup| backup.last_modified),
    })).into_response()
}

/// Protected: set or change the backup passphrase, re-encrypting the existing
/// backup if present. Initial set (none yet, or only the old default) does not
/// require the old passphrase; afterwards the old passphrase must be supplied.
async fn put_backup_passphrase(
    State(state): State<AppState>,
    Json(body): Json<ChangePassphraseBody>,
) -> Response {
    let result = join_backend(tokio::task::spawn_blocking(move || {
        let token = state.api_token.as_deref().map(|s| s.as_str()).unwrap_or("");

        if body.new_passphrase.len() < 8 {
            return Err(BackendError::Internal(
                "new passphrase must be at least 8 characters".to_string(),
            ));
        }

        // It would count as none, and no backup would be made.
        if body.new_passphrase == crate::backup::OLD_DEFAULT_PASSPHRASE {
            return Err(BackendError::Internal(
                "that passphrase is the old default, which is public: choose another".to_string(),
            ));
        }

        let stored = crate::backup::read_passphrase(&state.passphrase_path, token)
            .map_err(|e| BackendError::Internal(format!("read passphrase: {e}")))?;

        // Verify old passphrase (constant-time to avoid timing leaks). On an
        // initial set there is nothing to verify against.
        if let Some(stored) = &stored {
            if !token_matches(stored, body.old_passphrase.as_deref().unwrap_or("")) {
                return Err(BackendError::Internal("old passphrase does not match".to_string()));
            }
        }

        // Re-encrypt existing backup with new passphrase if one exists. On an
        // initial set it can be one made with the old default. If that does not
        // open it, it stays as it is, and the next backup replaces it.
        if state.backup_path.exists() {
            let opens_with = stored.as_deref().unwrap_or(crate::backup::OLD_DEFAULT_PASSPHRASE);
            let opened = crate::backup::read_backup(&state.backup_path)
                .and_then(|envelope| crate::backup::decrypt_backup(&envelope, opens_with));
            match opened {
                Ok(payload) => {
                    let new_envelope = crate::backup::encrypt_backup(
                        &payload,
                        &body.new_passphrase,
                        crate::backup::DEFAULT_M_COST,
                        crate::backup::DEFAULT_T_COST,
                        crate::backup::DEFAULT_P_COST,
                    ).map_err(|e| BackendError::Internal(e))?;
                    crate::backup::reseal_backup(&state.backup_path, &new_envelope)
                        .map_err(|e| BackendError::Internal(e))?;
                }
                Err(_) if stored.is_none() => {}
                Err(e) => return Err(BackendError::Internal(e)),
            }
        }

        // Store new passphrase.
        crate::backup::write_passphrase(&state.passphrase_path, &body.new_passphrase, token)
            .map_err(|e| BackendError::Internal(e))?;

        Ok::<_, BackendError>(())
    })).await;

    match result {
        Ok(()) => Json(serde_json::json!({"ok": true})).into_response(),
        Err(e) => backend_to_http(e),
    }
}

/// Fire-and-forget: export a fresh backup after a slot-modifying operation,
/// once the owner has set a passphrase to keep it under.
/// Runs in a background tokio task. Errors are logged, not propagated.
fn trigger_auto_snapshot(state: AppState) {
    if state.backend.is_locked() {
        return;
    }
    tokio::spawn(async move {
        let result = join_backend(tokio::task::spawn_blocking(move || save_backup(&state))).await;

        match result {
            Ok(Some(_)) => log::info!("Auto-snapshot: backup saved"),
            Ok(None) => {
                log::info!("Auto-snapshot: none made, as no backup passphrase is set (PUT /api/backup/passphrase)")
            }
            Err(e) => log::warn!("Auto-snapshot failed: {e}"),
        }
    });
}

// ---------------------------------------------------------------------------
// WebSocket log streaming
// ---------------------------------------------------------------------------

/// Query string for the /api/logs WebSocket. Browsers cannot set custom
/// headers on WebSocket upgrades, so the bearer token travels as `?token=`
/// instead of an `Authorization` header (HD-M2).
#[derive(Deserialize)]
struct LogsQuery {
    token: Option<String>,
}

async fn ws_logs(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    Query(query): Query<LogsQuery>,
) -> Response {
    // Same bearer check as the protected routes, via query param. Without it
    // any web page a LAN user visits could open this cross-origin WebSocket
    // and stream live device activity (signing, client pubkeys, slot labels).
    if let Some(expected) = state.api_token.as_ref() {
        let presented = query.token.as_deref().unwrap_or("");
        if !token_matches(expected, presented) {
            return api_err(
                StatusCode::UNAUTHORIZED,
                "bearer token required (pass as ?token=)",
            );
        }
    }
    let rx = state.log_tx.subscribe();
    ws.on_upgrade(move |socket| handle_ws_logs(socket, rx))
}

async fn handle_ws_logs(mut socket: WebSocket, mut rx: broadcast::Receiver<String>) {
    while let Ok(line) = rx.recv().await {
        if socket.send(Message::Text(line.into())).await.is_err() {
            break; // Client disconnected.
        }
    }
}

/// Background task: poll the serial port for log output when the mutex is free.
/// Looks after the signer's session between requests, and broadcasts the
/// non-frame bytes (ESP-IDF log lines) it reads (`SerialBackend::tend`).
///
/// Uses spawn_blocking for the serial read to avoid blocking tokio workers.
/// With VMIN=0/VTIME=1, each read returns within 100ms even if no data arrives.
/// Only spawned in Hard mode; Soft mode has no serial port to poll.
pub async fn log_poller(backend: Arc<SerialBackend>, tx: broadcast::Sender<String>) {
    let mut line_buf = String::new();

    loop {
        let backend = Arc::clone(&backend);
        let read_result = tokio::task::spawn_blocking(move || backend.tend()).await.unwrap_or(None);

        if let Some(bytes) = read_result {
            let text = String::from_utf8_lossy(&bytes);
            line_buf.push_str(&text);

            while let Some(pos) = line_buf.find('\n') {
                let line = line_buf[..pos].trim().to_string();
                line_buf = line_buf[pos + 1..].to_string();
                if !line.is_empty() {
                    let _ = tx.send(line);
                }
            }
        }

        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

/// Bearer token auth middleware. Skipped when `state.api_token` is None
/// (dev mode). The only protected routes are those mounted under the
/// protected sub-router below -- public routes do not go through this
/// middleware.
async fn require_bearer(
    State(state): State<AppState>,
    req: axum::extract::Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let Some(expected) = state.api_token.as_ref() else {
        // Auth disabled -- pass through.
        return Ok(next.run(req).await);
    };

    let header = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    let presented = header.strip_prefix("Bearer ").unwrap_or("");

    // Constant-time comparison to avoid leaking token length / bytes.
    if !token_matches(expected, presented) {
        return Err(StatusCode::UNAUTHORIZED);
    }

    Ok(next.run(req).await)
}

// Note: Sapwood's index.html is served statically by the ServeDir fallback
// below (ServeDir serves index.html for `/`). The API token is deliberately
// NOT templated into the page: injecting it let any unauthenticated LAN
// client fetch `/` and extract full API access. Sapwood treats the literal
// `__HEARTWOOD_API_TOKEN__` placeholder as "no token" and prompts the
// operator to enter it instead.
pub fn router(state: AppState, sapwood_dir: Option<&str>, enable_cors: bool) -> Router {
    // Protected routes -- require Bearer token when state.api_token is Some.
    let protected: Router<AppState> = Router::new()
        .route("/api/status", get(get_status))
        .route("/api/masters", post(create_master))
        .route("/api/masters/{slot}", delete(delete_master))
        .route("/api/slots/{master}", get(get_slots).post(create_slot))
        .route("/api/slots/{master}/{index}", put(update_slot).delete(delete_slot))
        .route("/api/slots/{master}/{index}/uri", get(get_slot_uri))
        .route("/api/device/factory-reset", post(factory_reset))
        .route("/api/vault/status", get(get_vault_status))
        .route("/api/vault/enable", post(post_vault_enable))
        .route("/api/vault/disable", post(post_vault_disable))
        .route("/api/vault/export", get(get_vault_export))
        .route("/api/device/ota", post(ota_upload))
        .route("/api/daemon/restart", post(daemon_restart))
        .route("/api/unlock", post(post_unlock))
        .route("/api/lock", post(post_lock))
        .route("/api/approvals", get(get_approvals))
        .route("/api/approvals/{id}", post(post_approval))
        .route("/api/backup", get(get_backup))
        .route("/api/backup/export", post(post_backup_export))
        .route("/api/backup/import", post(post_backup_import))
        .route("/api/backup/status", get(get_backup_status))
        .route("/api/backup/passphrase", put(put_backup_passphrase))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_bearer));

    // Public routes:
    //   /api/info -- basic daemon info, public by definition (no secrets).
    //   /api/logs -- read-only WebSocket stream of device log lines. Browsers
    //     cannot send custom headers on WebSocket upgrades, so this route
    //     takes the bearer token as a ?token= query parameter instead of the
    //     Authorization header (checked in the handler when api_token is
    //     set). The log content carries no secrets, but signing activity and
    //     client metadata are no longer broadcast to unauthenticated
    //     cross-origin pages (HD-M2).
    let public: Router<AppState> = Router::new()
        .route("/api/info", get(get_info))
        .route("/api/logs", get(ws_logs));

    let app: Router<AppState> = Router::new().merge(protected).merge(public);

    // Finalise state; from here on the router is Router<()> and can take
    // layers and fallback services that do not use AppState.
    let mut app = app.with_state(state);

    if enable_cors {
        use tower_http::cors::{Any, CorsLayer};
        let cors = CorsLayer::new()
            .allow_origin(Any)
            .allow_methods(Any)
            .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE]);
        app = app.layer(cors);
    }

    if let Some(dir) = sapwood_dir {
        // Everything else under sapwood_dir (assets, favicon, etc) is served as-is.
        let serve = tower_http::services::ServeDir::new(dir);
        app = app.fallback_service(serve);
    }

    app
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_slot_update_carries_bound_identity_and_only_the_fields_given() {
        let body: UpdateSlotBody =
            serde_json::from_value(serde_json::json!({"bound_identity": "AB".repeat(32)})).unwrap();
        let patch = serde_json::to_value(body.checked().unwrap()).unwrap();
        assert_eq!(patch, serde_json::json!({"bound_identity": "ab".repeat(32)}));

        let body: UpdateSlotBody = serde_json::from_value(serde_json::json!({"label": "phone"})).unwrap();
        assert_eq!(serde_json::to_value(body.checked().unwrap()).unwrap(), serde_json::json!({"label": "phone"}));
    }

    #[test]
    fn a_bound_identity_the_board_would_ignore_is_refused() {
        for bad in ["ab".repeat(31), "ab".repeat(33), "zz".repeat(32), String::new()] {
            let body: UpdateSlotBody = serde_json::from_value(serde_json::json!({"bound_identity": bad})).unwrap();
            assert!(body.checked().is_err(), "{bad}");
        }
        let null_body: UpdateSlotBody =
            serde_json::from_value(serde_json::json!({"bound_identity": null})).unwrap();
        assert!(null_body.checked().is_err());
    }

    #[test]
    fn a_backup_matches_hard_mode_rows_by_npub_and_never_a_persona() {
        let master = [0x11u8; 32];
        let persona = [0x22u8; 32];
        let npub = |k: &[u8; 32]| heartwood_common::encoding::encode_npub(k);
        // Hard mode: PROVISION_LIST rows, npub only, personas flagged.
        let hard = vec![
            serde_json::json!({"slot": 0, "label": "m", "mode": 1, "npub": npub(&master), "locked": false}),
            serde_json::json!({"slot": 0, "label": "p", "npub": npub(&persona), "persona": true}),
        ];
        assert_eq!(device_master_keys(&hard), [heartwood_common::hex::hex_encode(&master)]);
        // Soft mode: `pubkey` as well.
        let soft = vec![serde_json::json!({
            "index": 0, "npub": npub(&master), "pubkey": heartwood_common::hex::hex_encode(&master)
        })];
        assert_eq!(device_master_keys(&soft), [heartwood_common::hex::hex_encode(&master)]);
        // A row naming no key is skipped, not matched.
        assert!(device_master_keys(&[serde_json::json!({"slot": 3, "npub": "npub1nonsense"})]).is_empty());
    }

    #[test]
    fn token_matches_accepts_identical_tokens() {
        assert!(token_matches("abc123", "abc123"));
    }

    #[test]
    fn token_matches_rejects_wrong_and_mismatched_length() {
        assert!(!token_matches("abc123", "abc124"));
        assert!(!token_matches("abc123", "abc12"));
        assert!(!token_matches("abc123", "abc1234"));
        assert!(!token_matches("abc123", ""));
    }
}

#[cfg(test)]
mod passphrase_tests {
    use super::*;
    use crate::backup::{self, OLD_DEFAULT_PASSPHRASE};

    const TOKEN: &str = "a token";

    fn bridge(dir: &tempfile::TempDir) -> AppState {
        AppState {
            backend: Arc::new(crate::backend::soft::SoftBackend::new(dir.path().to_path_buf())),
            daemon_info: Arc::new(DaemonInfo { tier: Tier::Soft, relays: vec![], start_time: Instant::now() }),
            log_tx: broadcast::channel(1).0,
            api_token: Some(Arc::new(TOKEN.to_string())),
            backup_path: dir.path().join("backup.json"),
            passphrase_path: dir.path().join("backup-passphrase.json"),
            vault_key_path: dir.path().join("vault.key"),
        }
    }

    async fn set(bridge: &AppState, old: Option<&str>, new: &str) -> StatusCode {
        let body = ChangePassphraseBody { old_passphrase: old.map(str::to_string), new_passphrase: new.to_string() };
        put_backup_passphrase(State(bridge.clone()), Json(body)).await.status()
    }

    fn save_backup_under(bridge: &AppState, passphrase: &str) {
        let payload = heartwood_common::backup::BackupPayload {
            persona_registry_unreadable: 0,
            created_at: 1_700_000_000,
            device_id: "ab".repeat(32),
            bridge_secret: "cd".repeat(32),
            note_inventory: None,
            note_inventory_unreadable: 0,
            masters: vec![],
        };
        let envelope = backup::encrypt_backup(&payload, passphrase, 256, 1, 1).unwrap();
        backup::write_backup(&bridge.backup_path, &envelope).unwrap();
    }

    /// What the status says of the passphrase, and when it says the last backup was made.
    async fn status(bridge: &AppState) -> (String, Option<u64>) {
        let reply = get_backup_status(State(bridge.clone())).await;
        assert_eq!(reply.status(), StatusCode::OK);
        let body = axum::body::to_bytes(reply.into_body(), 1024).await.unwrap();
        let said: serde_json::Value = serde_json::from_slice(&body).unwrap();
        (said["passphrase_state"].as_str().unwrap().to_string(), said["last_modified"].as_u64())
    }

    fn backup_opens_with(bridge: &AppState, passphrase: &str) -> bool {
        backup::decrypt_backup(&backup::read_backup(&bridge.backup_path).unwrap(), passphrase).is_ok()
    }

    #[tokio::test]
    async fn a_first_passphrase_reseals_a_backup_made_with_the_old_default() {
        // As the old default is stored: with this token, by a bridge without one, or not at all.
        for sealed_with in [Some(TOKEN), Some(""), None] {
            let dir = tempfile::tempdir().unwrap();
            let bridge = bridge(&dir);
            if let Some(token) = sealed_with {
                backup::write_passphrase(&bridge.passphrase_path, OLD_DEFAULT_PASSPHRASE, token).unwrap();
            }
            save_backup_under(&bridge, OLD_DEFAULT_PASSPHRASE);

            assert_eq!(set(&bridge, None, OLD_DEFAULT_PASSPHRASE).await, StatusCode::INTERNAL_SERVER_ERROR);
            assert!(backup_opens_with(&bridge, OLD_DEFAULT_PASSPHRASE));

            assert_eq!(set(&bridge, None, "a passphrase").await, StatusCode::OK, "{sealed_with:?}");
            assert!(backup_opens_with(&bridge, "a passphrase"), "{sealed_with:?}");
            assert_eq!(set(&bridge, None, "another one").await, StatusCode::INTERNAL_SERVER_ERROR);
        }
    }

    #[tokio::test]
    async fn the_status_tells_the_passphrase_and_the_age_of_what_is_in_the_backup() {
        let dir = tempfile::tempdir().unwrap();
        let bridge = bridge(&dir);
        assert_eq!(status(&bridge).await, ("none".into(), None));
        backup::write_passphrase(&bridge.passphrase_path, OLD_DEFAULT_PASSPHRASE, TOKEN).unwrap();
        save_backup_under(&bridge, OLD_DEFAULT_PASSPHRASE);
        let made = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        std::fs::File::options().write(true).open(&bridge.backup_path).unwrap().set_modified(made).unwrap();
        assert_eq!(status(&bridge).await, ("none".into(), Some(1_700_000_000)));

        // Both seal the backup again. What is in it is as old as it was.
        assert_eq!(set(&bridge, None, "a passphrase").await, StatusCode::OK);
        assert_eq!(status(&bridge).await, ("set".into(), Some(1_700_000_000)));
        assert_eq!(set(&bridge, Some("a passphrase"), "another one").await, StatusCode::OK);
        assert!(backup_opens_with(&bridge, "another one"));
        assert_eq!(status(&bridge).await, ("set".into(), Some(1_700_000_000)));

        backup::write_passphrase(&bridge.passphrase_path, "another one", "an earlier token").unwrap();
        assert_eq!(status(&bridge).await.0, "unreadable");
    }

    #[tokio::test]
    async fn a_first_passphrase_leaves_a_backup_it_cannot_open_as_it_is() {
        let dir = tempfile::tempdir().unwrap();
        let bridge = bridge(&dir);
        save_backup_under(&bridge, "a lost passphrase");
        assert_eq!(set(&bridge, None, "a passphrase").await, StatusCode::OK);
        assert!(backup_opens_with(&bridge, "a lost passphrase"));
    }
}

#[cfg(test)]
mod refusal_tests {
    use super::*;

    #[test]
    fn a_signer_refusal_is_a_422_not_a_daemon_fault() {
        let refused = backend_to_http(BackendError::Refused("slot list too large".into()));
        assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let internal = backend_to_http(BackendError::Internal("ESP32 sent NACK".into()));
        assert_eq!(internal.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[tokio::test]
    async fn only_a_signer_on_its_way_back_is_worth_waiting_for() {
        for (err, reconnecting) in [
            (BackendError::DeviceReconnecting, Some(true)),
            (BackendError::DeviceRefusesBridge, None),
            (BackendError::DeviceSessionLost, None),
        ] {
            let reply = backend_to_http(err);
            assert_eq!(reply.status(), StatusCode::SERVICE_UNAVAILABLE);
            let body = axum::body::to_bytes(reply.into_body(), 1024).await.unwrap();
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(json.get("reconnecting").and_then(|v| v.as_bool()), reconnecting, "{json}");
            // Sapwood takes any 503 with this word in it for a locked keystore.
            assert!(!json["error"].as_str().unwrap().contains("locked"), "{json}");
        }
    }
}
