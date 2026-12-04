//! Golden bytes for every serialised form of a pairing table.
//!
//! `ConnectSlot`'s in-RAM layout changes (a compact method set, keys as
//! bytes) must not change a single byte that leaves RAM: the slot codec's
//! JSON (legacy and extended `g4` shapes), the compact pairing record, the
//! backup file, the management replies built from slots and the redacted
//! slot heartwoodd's Soft mode answers with. Nor may it change a policy
//! decision or the result of a mutation.
//!
//! The fixture `tests/fixtures/pairing-golden-v1.json` was written by this
//! test on the commit before that change (`PAIRING_GOLDEN_BLESS=1`). Each
//! case is a table as JSON (the input), built here from operations that take
//! and give only text, so this file compiles unchanged on either side of the
//! change, and every output computed from it. A run compares both: the
//! builders must still make the same inputs, and every output must be the
//! same bytes.
//!
//! Cases marked `refused` hold a key or secret that is not lowercase 64-hex.
//! The legacy JSON shape reads them and the loader's `validate_slot_table`
//! refuses them; with keys held as bytes the JSON reader refuses them. Either
//! way no table holding one is ever served, so for those cases the test pins
//! only that: the table is not accepted.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use serde_json::{json, Value};

use crate::hex::hex_encode;
use crate::mgmt::{client_summary, encode_list_clients_reply, encode_usb_slot_list, identity_revocation_result};
use crate::policy::{
    authorize_pubkey_on_unique_slot, can_record_client_identity, classify_connect_pubkey, client_identity_approved,
    evaluate_slot_policy_for_event, find_slot_by_pubkey, find_slot_by_secret, grant_slot_method, grant_slot_signing,
    migrate_client_grants, narrows_only, record_client_identity, redact_slot, remove_ambiguous_pubkeys,
    remove_authorized_pubkey, sanitise_imported_slot, set_slot_bound_identity, slot_authority_changed,
    slot_authorizes, slot_table_unsaved, strict_slot_denies_method, validate_slot_table, ConnectSlot,
    CONNECT_SAFE_METHODS,
};

const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/pairing-golden-v1.json");

// --- deterministic keys --------------------------------------------------------

fn key(n: u8) -> String {
    let mut b = [0x5a; 32];
    b[0] = n;
    b[31] = n.wrapping_mul(7);
    hex_encode(&b)
}

fn secret(n: u8) -> String {
    let mut b = [0xa5; 32];
    b[0] = n;
    b[1] = n.wrapping_mul(3);
    hex_encode(&b)
}

fn identity(n: u8) -> [u8; 32] {
    let mut b = [0x3c; 32];
    b[0] = n;
    b
}

// --- building tables from text -------------------------------------------------

fn parse(json: &str) -> Vec<ConnectSlot> {
    serde_json::from_str(json).expect("corpus table parses")
}

fn text(slots: &[ConnectSlot]) -> String {
    serde_json::to_string(slots).expect("corpus table serialises")
}

/// A pairing as `create_slot` makes one, in the legacy shape (no snapshot).
fn fresh_json(index: u8, label: &str, secret: &str) -> Value {
    json!({
        "slot_index": index,
        "label": label,
        "secret": secret,
        "allowed_methods": CONNECT_SAFE_METHODS,
        "auto_approve": true,
    })
}

fn table(slots: Vec<Value>) -> Vec<ConnectSlot> {
    parse(&Value::Array(slots).to_string())
}

/// A typical app as the firmware makes one: the snapshot from the start (the
/// boot migration of a fresh pairing), one key bound, signing granted on the
/// first press, one identity approved.
fn typical(index: u8, label: &str) -> ConnectSlot {
    let mut t = table(vec![fresh_json(index, label, &secret(index))]);
    migrate_client_grants(&mut t).unwrap();
    let client = key(0x40 + index);
    assert!(authorize_pubkey_on_unique_slot(&mut t, index, &client));
    grant_slot_signing(&mut t[0]);
    assert!(record_client_identity(&mut t[0], &client, &identity(0x80 + index)));
    t.pop().unwrap()
}

/// The same app on firmware before client grants: legacy shape, a tag.
fn typical_legacy(index: u8, label: &str) -> ConnectSlot {
    let mut t = table(vec![fresh_json(index, label, &secret(index))]);
    let client = key(0x40 + index);
    assert!(authorize_pubkey_on_unique_slot(&mut t, index, &client));
    grant_slot_signing(&mut t[0]);
    assert!(record_client_identity(&mut t[0], &client, &identity(0x80 + index)));
    t.pop().unwrap()
}

/// Every method name `list_clients_memory` uses: known and unknown names.
const METHODS: &[&str] = &[
    "connect", "ping", "get_public_key", "sign_event", "nip04_encrypt", "nip04_decrypt",
    "nip44_encrypt", "nip44_decrypt", "get_relays", "switch_relays", "heartwood_derive",
    "heartwood_list_identities", "heartwood_switch", "heartwood_create_proof",
    "heartwood_verify_proof", "heartwood_recover", "heartwood_remove_persona",
    "heartwood_rename_persona", "heartwood_note_put", "heartwood_note_get",
    "heartwood_note_list", "heartwood_note_delete", "heartwood_note_rename",
    "heartwood_note_send", "heartwood_note_receive", "heartwood_cash_balance",
    "heartwood_cash_send", "heartwood_cash_receive", "heartwood_cash_history",
    "heartwood_cash_mint", "heartwood_cash_melt", "heartwood_cash_swap",
];

/// The corpus: (name, refused, table as JSON).
fn corpus() -> Vec<(&'static str, bool, String)> {
    let mut out: Vec<(&'static str, bool, String)> = Vec::new();
    let mut add = |name: &'static str, slots: &[ConnectSlot]| out.push((name, false, text(slots)));

    add("empty", &[]);
    add("legacy fresh", &table(vec![fresh_json(0, "nostrudel desktop", &secret(0))]));
    add("legacy typical", &[typical_legacy(1, "Amethyst phone")]);
    add("extended fresh", &{
        let mut t = table(vec![fresh_json(0, "Coracle", &secret(2))]);
        migrate_client_grants(&mut t).unwrap();
        t
    });
    add("extended typical", &[typical(3, "Primal web")]);
    add("legacy typical migrated", &{
        let mut t = vec![typical_legacy(4, "signet-app")];
        migrate_client_grants(&mut t).unwrap();
        t
    });
    let labels = ["nostrudel desktop", "Amethyst phone", "Coracle", "Primal web", "signet-app", "Wordle clone"];
    add("six typical apps", &(0..6).map(|i| typical(i as u8, labels[i])).collect::<Vec<_>>());

    // Strict v2 / site link: exact methods out of canonical order, 8 kinds,
    // a bound identity, one key.
    add("strict v2", &{
        let mut t = table(vec![json!({
            "slot_index": 2,
            "label": "site link 02",
            "secret": secret(20),
            "allowed_methods": ["get_public_key", "sign_event", "nip44_encrypt", "nip44_decrypt"],
            "allowed_kinds": [0, 1, 3, 6, 7, 9734, 10002, 30023],
            "auto_approve": true,
            "signing_approved": true,
            "strict_permissions": true,
            "bound_identity": hex_encode(&identity(0x21)),
        })]);
        migrate_client_grants(&mut t).unwrap();
        assert!(authorize_pubkey_on_unique_slot(&mut t, 2, &key(0x22)));
        t
    });

    // Re-paired: nine keys through the FIFO cap, signing, a grant each for two.
    add("re-paired 8 keys", &{
        let mut t = table(vec![fresh_json(5, "re-paired", &secret(5))]);
        migrate_client_grants(&mut t).unwrap();
        for k in 0..9u8 {
            assert!(authorize_pubkey_on_unique_slot(&mut t, 5, &key(0x60 + k)));
        }
        grant_slot_signing(&mut t[0]);
        assert!(record_client_identity(&mut t[0], &key(0x68), &identity(1)));
        assert!(record_client_identity(&mut t[0], &key(0x63), &identity(2)));
        t
    });
    add("re-paired 8 keys legacy", &{
        let mut t = table(vec![fresh_json(6, "re-paired old", &secret(6))]);
        for k in 0..10u8 {
            assert!(authorize_pubkey_on_unique_slot(&mut t, 6, &key(0x70 + k)));
        }
        grant_slot_signing(&mut t[0]);
        t
    });

    // The worst case the caps allow: 8 keys, 16 grants, 32 methods (known and
    // unknown, not in canonical order), 64 kinds, every flag, a long label.
    add("worst", &{
        let mut t = table(vec![json!({
            "slot_index": 15,
            "label": format!("{:-<64}", "App with a long label "),
            "secret": secret(15),
            "allowed_methods": METHODS,
            "allowed_kinds": (0..64u64).map(|k| 30_000 + k * 977).collect::<Vec<_>>(),
            "auto_approve": true,
            "signing_approved": true,
            "strict_permissions": true,
            "escalate": true,
            "petition_on_deny": true,
            "audit_child_wrap": true,
            "guardian_notice_wrap": true,
            "bound_identity": hex_encode(&identity(0xf0)),
        })]);
        migrate_client_grants(&mut t).unwrap();
        for k in 0..8u8 {
            assert!(authorize_pubkey_on_unique_slot(&mut t, 15, &key(0x90 + k)));
        }
        for g in 0..16u8 {
            assert!(record_client_identity(&mut t[0], &key(0x90 + g / 2), &identity(0xa0 + g)));
        }
        t
    });

    // The owner mark: one more method name, careful kinds.
    add("owner pairing", &{
        let mut t = table(vec![json!({
            "slot_index": 7,
            "label": "My Signet",
            "secret": secret(7),
            "allowed_methods": ["nip44_encrypt", "nip44_decrypt", "nip04_encrypt", "nip04_decrypt",
                                "get_public_key", "sign_event", crate::owner_pairing::OWNER_MARK],
            "allowed_kinds": crate::owner_pairing::CAREFUL_KINDS,
            "auto_approve": true,
            "signing_approved": true,
        })]);
        migrate_client_grants(&mut t).unwrap();
        assert!(authorize_pubkey_on_unique_slot(&mut t, 7, &key(0x07)));
        t
    });

    // Legacy shapes the JSON reader takes and the loader refuses or keeps:
    // odd method lists (duplicates, empty, long, too many, unknown, order).
    add("legacy odd methods", &table(vec![json!({
        "slot_index": 8,
        "label": "odd methods",
        "secret": secret(8),
        "allowed_methods": ["sign_event", "custom", "sign_event", "", "x".repeat(70), "get_public_key", "custom", "nip44_encrypt"],
        "auto_approve": true,
    })]));
    add("legacy too many methods", &table(vec![json!({
        "slot_index": 9,
        "label": "forty methods",
        "secret": secret(9),
        "allowed_methods": (0..40).map(|i| if i < METHODS.len() { METHODS[i].to_string() } else { format!("extra_{i}") }).collect::<Vec<_>>(),
    })]));
    add("legacy reversed known methods", &{
        let mut m: Vec<&str> = crate::pairing_record::METHODS_V1.to_vec();
        m.reverse();
        let mut t = table(vec![json!({"slot_index": 10, "label": "reversed", "secret": secret(10), "allowed_methods": m})]);
        migrate_client_grants(&mut t).unwrap();
        t
    });
    // Old blobs: a current key not in the list, a key listed twice, a bound
    // identity with tags, nothing but a secret.
    add("legacy current not listed", &table(vec![json!({
        "slot_index": 11, "label": "old", "secret": secret(11),
        "current_pubkey": key(0x11), "allowed_methods": ["sign_event"], "signing_approved": true,
    })]));
    add("legacy key listed twice", &table(vec![json!({
        "slot_index": 12, "label": "twice", "secret": secret(12),
        "current_pubkey": key(0x12), "authorized_pubkeys": [key(0x12), key(0x13), key(0x12)], "wb": true,
    })]));
    add("legacy bound and tags", &table(vec![json!({
        "slot_index": 13, "label": "bound", "secret": secret(13),
        "current_pubkey": key(0x14), "authorized_pubkeys": [key(0x15), key(0x14)],
        "bound_identity": hex_encode(&identity(0x13)), "ids": "aaaaaaaaaaaaaaaabbbbbbbbbbbbbbbb", "wb": true,
    })]));
    add("legacy minimal", &table(vec![json!({"slot_index": 14, "label": "", "secret": secret(14)})]));
    // A table whose key two slots share (written before unique ownership).
    add("legacy ambiguous key", &table(vec![
        json!({"slot_index": 0, "label": "a", "secret": secret(30), "current_pubkey": key(0x30), "authorized_pubkeys": [key(0x30), key(0x31)]}),
        json!({"slot_index": 1, "label": "b", "secret": secret(31), "current_pubkey": key(0x31), "authorized_pubkeys": [key(0x31)]}),
    ]));
    // A mixed table: one migrated, one legacy, one strict.
    add("mixed table", &{
        let mut t = vec![typical(0, "one"), typical_legacy(1, "two")];
        t.push(table(vec![json!({
            "slot_index": 2, "label": "three", "secret": secret(40),
            "allowed_methods": ["nip44_decrypt"], "strict_permissions": true,
        })]).pop().unwrap());
        t
    });

    // Keys and secrets that are not lowercase 64-hex: refused.
    let mut refused = |name: &'static str, slot: Value| out.push((name, true, Value::Array(vec![slot]).to_string()));
    let upper = secret(50).to_uppercase();
    refused("uppercase secret", json!({"slot_index": 0, "label": "x", "secret": upper}));
    refused("short secret", json!({"slot_index": 0, "label": "x", "secret": &secret(51)[..62]}));
    refused("empty secret", json!({"slot_index": 0, "label": "x", "secret": ""}));
    refused("non-hex secret", json!({"slot_index": 0, "label": "x", "secret": "zz".repeat(32)}));
    refused("uppercase current", json!({"slot_index": 0, "label": "x", "secret": secret(52), "current_pubkey": key(0x52).to_uppercase()}));
    refused("short authorized", json!({"slot_index": 0, "label": "x", "secret": secret(53), "authorized_pubkeys": [&key(0x53)[..63]]}));
    refused("non-hex authorized", json!({"slot_index": 0, "label": "x", "secret": secret(54), "authorized_pubkeys": ["abc"]}));
    out
}

// --- outputs -------------------------------------------------------------------

fn result<T, E: core::fmt::Debug>(r: Result<T, E>, ok: impl FnOnce(T) -> Value) -> Value {
    match r {
        Ok(v) => ok(v),
        Err(e) => json!({ "err": format!("{e:?}") }),
    }
}

/// SHA-256 of a table's JSON: the mutation results are pinned by digest, so
/// the fixture stays readable; the serialised forms above are kept whole.
fn digest(slots: &[ConnectSlot]) -> String {
    match serde_json::to_string(slots) {
        Ok(json) => sha(json.as_bytes()),
        Err(e) => format!("does not serialise: {e}"),
    }
}

/// SHA-256, hex: for outputs that repeat bytes pinned whole elsewhere.
fn sha(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex_encode(&Sha256::digest(bytes))
}

fn record(slots: &[ConnectSlot]) -> Value {
    result(crate::pairing_record::encode(slots, usize::MAX), |bytes| {
        let back = crate::pairing_record::decode(&bytes).expect("a record decodes");
        assert!(crate::pairing_record::tables_identical(&back, slots));
        json!({ "hex": hex_encode(&bytes), "json": sha(text(&back).as_bytes()), "unsaved": slot_table_unsaved(Some(&bytes), slots) })
    })
}

fn backup(slots: &[ConnectSlot]) -> Value {
    let payload = json!({
        "created_at": 1_700_000_000u64,
        "device_id": "dd".repeat(32),
        "masters": [{
            "slot": 0, "label": "main", "mode": 1, "derivation_version": 1,
            "pubkey": "ee".repeat(32),
            "connection_slots": serde_json::from_str::<Value>(&text(slots)).unwrap(),
        }],
        "bridge_secret": "ff".repeat(32),
    });
    let parsed: crate::backup::BackupPayload = serde_json::from_value(payload).expect("backup parses");
    Value::String(serde_json::to_string(&parsed).unwrap())
}

/// Every key, secret and identity the corpus uses, plus near misses.
fn probe_keys() -> Vec<String> {
    let mut keys: Vec<String> = (0..=0xffu8).map(key).collect();
    keys.push(key(0x40).to_uppercase());
    keys.push(key(0x41)[..62].to_string());
    keys.push(String::new());
    keys
}

fn probe_secrets() -> Vec<String> {
    let mut s: Vec<String> = (0..64u8).map(secret).collect();
    s.push(secret(3).to_uppercase());
    s.push(secret(3)[..62].to_string());
    s.push(String::new());
    s
}

const PROBE_METHODS: &[&str] = &[
    "sign_event", "get_public_key", "nip44_encrypt", "nip44_decrypt", "nip04_encrypt", "ping", "connect",
    "heartwood_list_identities", "heartwood_owner_vault", "heartwood_approve_bundle", "custom", "", "heartwood_cash_swap",
];

fn decisions(slots: &[ConnectSlot]) -> Value {
    let keys = probe_keys();
    let by_key: Vec<Value> = keys
        .iter()
        .map(|k| {
            json!([
                find_slot_by_pubkey(slots, k).map(|s| s.slot_index),
                slots.iter().map(|s| format!("{:?}{}", classify_connect_pubkey(s, k), slot_authorizes(s, k) as u8)).collect::<Vec<_>>(),
            ])
        })
        .filter(|v| v[0] != Value::Null || v[1].as_array().unwrap().iter().any(|c| c.as_str() != Some("Unknown0") && c.as_str() != Some("FirstUse0")))
        .collect();
    let by_secret: Vec<Value> =
        probe_secrets().iter().filter_map(|s| find_slot_by_secret(slots, s).map(|slot| json!([s, slot.slot_index]))).collect();
    let tiers: Vec<Value> = slots
        .iter()
        .map(|s| {
            let mut t = String::new();
            for m in PROBE_METHODS {
                for kind in [None, Some(0u64), Some(1), Some(22242), Some(30023)] {
                    let tier = evaluate_slot_policy_for_event(s, m, kind, kind == Some(22242));
                    t.push_str(&format!("{tier:?}")[..2]);
                }
                t.push(if strict_slot_denies_method(s, m) { 'D' } else { '-' });
                t.push('|');
            }
            Value::String(t)
        })
        .collect();
    let consent: Vec<Value> = slots
        .iter()
        .map(|s| {
            let mut c = String::new();
            for k in &keys {
                for id in [identity(1), identity(2), identity(0x13), identity(0x21), identity(0x80), identity(0x83), identity(0xa5)] {
                    if client_identity_approved(s, Some(k), &id) {
                        c.push_str(&format!("{}:{};", &k[..4.min(k.len())], id[0]));
                    }
                }
            }
            if client_identity_approved(s, None, &identity(0x13)) {
                c.push_str("none:13;");
            }
            c.push_str(if can_record_client_identity(s) { "R" } else { "-" });
            Value::String(c)
        })
        .collect();
    let owner: Vec<bool> = slots.iter().map(crate::owner_pairing::is_owner_pairing).collect();
    json!({ "by_key": by_key, "by_secret": by_secret, "tiers": tiers, "consent": consent, "owner": owner })
}

fn ops(slots: &[ConnectSlot]) -> Value {
    let mut out = serde_json::Map::new();
    let mut put = |name: &str, v: Value| {
        out.insert(name.to_string(), v);
    };
    // A new key on each slot, as `connect` with that slot's secret does.
    for s in slots {
        let mut t = slots.to_vec();
        let ok = authorize_pubkey_on_unique_slot(&mut t, s.slot_index, &key(0xee));
        put(&format!("bind new {}", s.slot_index), json!([ok, digest(&t), slot_authority_changed(slots, &t)]));
        let mut t = slots.to_vec();
        let ok = authorize_pubkey_on_unique_slot(&mut t, s.slot_index, &key(0x31));
        put(&format!("bind 0x31 {}", s.slot_index), json!([ok, digest(&t)]));
        let mut t = slots.to_vec();
        let ok = authorize_pubkey_on_unique_slot(&mut t, s.slot_index, &key(0x40).to_uppercase());
        put(&format!("bind upper {}", s.slot_index), json!([ok, digest(&t)]));
    }
    for (i, _) in slots.iter().enumerate() {
        for k in [key(0x30), key(0x31), key(0x12), key(0x14), key(0x15), key(0x60), key(0x68), key(0x40)] {
            let mut t = slots.to_vec();
            let r = remove_authorized_pubkey(&mut t[i], &k);
            if !matches!(r, crate::policy::RemoveAuthorizedPubkey::Missing) {
                put(&format!("remove {} {}", i, &k[..2]), json!([format!("{r:?}"), digest(&t)]));
            }
        }
        let mut t = slots.to_vec();
        grant_slot_signing(&mut t[i]);
        let a = grant_slot_method(&mut t[i], "heartwood_list_identities");
        let b = grant_slot_method(&mut t[i], "sign_event");
        put(&format!("grant {i}"), json!([a, b, digest(&t), narrows_only(&slots[i], &t[i]), narrows_only(&t[i], &slots[i])]));
        let mut t = slots.to_vec();
        let r = sanitise_imported_slot(&mut t[i]);
        put(&format!("sanitise {i}"), json!([format!("{r:?}"), digest(&t)]));
        let mut t = slots.to_vec();
        let changed = set_slot_bound_identity(&mut t[i], Some(hex_encode(&identity(0x55))));
        put(&format!("bind identity {i}"), json!([changed, digest(&t)]));
        let mut t = slots.to_vec();
        let dropped = crate::owner_pairing::drop_owner_mark(&mut t[i]);
        put(&format!("drop mark {i}"), json!([dropped, digest(&t)]));
        let mut narrowed = slots.to_vec();
        narrowed[i].allowed_methods.retain(|m| m != "sign_event" && m != "custom");
        narrowed[i].label.push_str(" renamed");
        put(&format!("narrow {i}"), json!([narrows_only(&slots[i], &narrowed[i]), slot_authority_changed(slots, &narrowed)]));
    }
    let mut t = slots.to_vec();
    let changed = remove_ambiguous_pubkeys(&mut t);
    put("remove ambiguous", json!([changed, digest(&t)]));
    let mut t = slots.to_vec();
    put("migrate", result(migrate_client_grants(&mut t), |changed| json!([changed, digest(&t), record(&t)["hex"].clone()])));
    Value::Object(out)
}

fn outputs(input: &str) -> Value {
    let slots = parse(input);
    let json_text = text(&slots);
    assert_eq!(json_text, input, "a corpus table re-serialises to itself");
    json!({
        "validate": result(validate_slot_table(&slots), |_| Value::Null),
        "record": record(&slots),
        "storage": result(crate::pairing_record::encode_for_storage(&slots, usize::MAX, true), |(b, f)| json!([sha(&b), format!("{f:?}")])),
        "storage_json_only": result(crate::pairing_record::encode_for_storage(&slots, usize::MAX, false), |(b, _)| Value::String(sha(&b))),
        "decode_stored_json": result(crate::pairing_record::decode_stored(input.as_bytes()), |(s, f)| json!([sha(text(&s).as_bytes()), format!("{f:?}")])),
        "list_clients": result(encode_list_clients_reply("req-1", &slots), Value::String),
        "usb_list": result(encode_usb_slot_list(&slots), Value::String),
        "summary": slots.iter().map(|s| sha(client_summary(s).to_string().as_bytes())).collect::<Vec<_>>(),
        "revocation": slots.iter().map(|s| sha(identity_revocation_result(s, false, 0).to_string().as_bytes())).collect::<Vec<_>>(),
        "redacted": slots.iter().map(|s| serde_json::to_string(&redact_slot(s)).unwrap()).collect::<Vec<_>>(),
        "backup": backup(&slots),
        "decisions": decisions(&slots),
        "ops": ops(&slots),
    })
}

/// Whether any loader would serve this table: it parses and validates.
fn accepted(input: &str) -> bool {
    serde_json::from_str::<Vec<ConnectSlot>>(input).is_ok_and(|s| validate_slot_table(&s).is_ok())
}

fn generate() -> Value {
    let cases: Vec<Value> = corpus()
        .into_iter()
        .map(|(name, refused, input)| {
            if refused {
                assert!(!accepted(&input), "{name}: a refused case must not load");
                json!({ "name": name, "refused": true, "input": input })
            } else {
                json!({ "name": name, "input": input, "out": outputs(&input) })
            }
        })
        .collect();
    json!({ "version": 1, "cases": cases })
}

#[test]
fn every_serialised_form_and_decision_matches_the_golden_bytes() {
    let now = generate();
    if std::env::var_os("PAIRING_GOLDEN_BLESS").is_some() {
        let mut body = serde_json::to_string_pretty(&now).unwrap();
        body.push('\n');
        std::fs::write(FIXTURE, body).unwrap();
        return;
    }
    let golden: Value = serde_json::from_str(&std::fs::read_to_string(FIXTURE).expect("golden fixture present")).unwrap();
    let (now, golden) = (now["cases"].as_array().unwrap(), golden["cases"].as_array().unwrap());
    assert_eq!(now.len(), golden.len(), "case count");
    for (n, g) in now.iter().zip(golden) {
        let name = g["name"].as_str().unwrap();
        assert_eq!(n["name"], g["name"]);
        assert_eq!(n["input"], g["input"], "{name}: the builders made a different table");
        if g["refused"] == true {
            assert_eq!(n["refused"], true, "{name}");
            continue;
        }
        for (field, want) in g["out"].as_object().unwrap() {
            if field == "ops" || field == "decisions" {
                for (op, want) in want.as_object().unwrap() {
                    if field == "ops" && bound_uppercase_on_legacy(n, op, want) {
                        continue;
                    }
                    assert_eq!(&n["out"][field][op], want, "{name}: {field} {op}");
                }
                assert_eq!(n["out"][field].as_object().unwrap().len(), want.as_object().unwrap().len(), "{name}: {field}");
            } else {
                assert_eq!(&n["out"][field], want, "{name}: {field}");
            }
        }
    }
}

/// The one deliberate change since the capture, pinned exactly. A legacy
/// slot (no grant snapshot) once took an uppercase client key as text, and
/// the table it left was one `validate_slot` refuses, so no load or save
/// ever held it; an extended slot always refused the key. Keys are bytes
/// now, so every slot refuses it and the table is left as it was. Every
/// other output, this op on an extended slot included, is unchanged.
fn bound_uppercase_on_legacy(now: &Value, op: &str, want: &Value) -> bool {
    let Some(index) = op.strip_prefix("bind upper ") else { return false };
    if want[0] != true {
        return false;
    }
    let slots = parse(now["input"].as_str().unwrap());
    let index: u8 = index.parse().unwrap();
    assert!(
        slots.iter().any(|s| s.slot_index == index && s.client_grants.is_none()),
        "only a legacy slot took an uppercase key"
    );
    assert_eq!(now["out"]["ops"][op], json!([false, digest(&slots)]), "refused, the table unchanged");
    true
}

#[test]
fn the_corpus_covers_every_shape_it_claims() {
    let cases = corpus();
    let tables: Vec<(bool, Vec<ConnectSlot>)> =
        cases.iter().filter(|c| !c.1).map(|c| (validate_slot_table(&parse(&c.2)).is_ok(), parse(&c.2))).collect();
    let slots = || tables.iter().flat_map(|(_, t)| t.iter());
    assert!(slots().any(|s| s.client_grants.is_none()), "legacy shape");
    assert!(slots().any(|s| s.client_grants.is_some()), "extended shape");
    assert!(slots().any(|s| s.authorized_pubkeys.len() == 8 && s.client_grants.is_some()), "eight keys");
    assert!(slots().any(|s| s.allowed_methods.len() == 32 && s.allowed_kinds.len() == 64), "caps");
    assert!(tables.iter().any(|(ok, _)| !ok), "a table the loader refuses but the codec reads");
    assert!(cases.iter().filter(|c| c.1).count() >= 7, "refused keys and secrets");
}
