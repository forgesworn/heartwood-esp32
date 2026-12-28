use heartwood_common::hex::hex_decode;
use heartwood_common::nip46::Nip46Response;
use heartwood_common::ota_sign::{ota_pubkey_from_seed, sign_ota_digest};
use heartwood_common::recovery_words::create_mnemonic_recovery_words;
use serde_json::{json, Value};

use super::*;

const OWNER: [u8; 32] = [11; 32];
const OTHER_OWNER: [u8; 32] = [12; 32];
const TEST_PHRASE: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const TEST_ROOT_HEX: &str = "cc92d213b5eccd19eb85c12c2cf6fd168f27c2cc347c51a7c4c62ac67795fc65";

fn image(version: u64, seed: &[u8; 32], target: &str, bytes: &[u8]) -> FirmwareImage {
    let digest = FirmwareImage::digest(version, bytes);
    FirmwareImage {
        version,
        bytes: bytes.to_vec(),
        signature: sign_ota_digest(seed, target, &digest),
    }
}

fn owner_image(version: u64) -> FirmwareImage {
    image(version, &OWNER, TARGET, b"virtual program")
}

fn owner_device() -> VirtualSigner {
    let mut device = VirtualSigner::provision(ota_pubkey_from_seed(&OWNER), owner_image(1));
    assert_eq!(device.boot(), Ok(1));
    device
}

fn backup() -> (Zeroizing<String>, String) {
    let root = hex_decode(TEST_ROOT_HEX).unwrap().try_into().unwrap();
    let npub = encode_npub(&public_key_xonly(&root).unwrap());
    (
        create_mnemonic_recovery_words(TEST_PHRASE, "").unwrap(),
        npub,
    )
}

fn restored_device() -> VirtualSigner {
    let mut device = owner_device();
    let (words, npub) = backup();
    device.restore(&words, "", &npub).unwrap();
    device
}

fn note(content: &str) -> Value {
    json!({ "created_at": 1_800_000_000u64, "kind": 1, "tags": [], "content": content })
}

fn request(id: &str, event: Value) -> Vec<u8> {
    serde_json::to_vec(&json!({ "id": id, "method": "sign_event", "params": [event.to_string()] }))
        .unwrap()
}

fn accept_after_rendering(device: &mut VirtualSigner) -> Approved {
    assert!(device.button(false).unwrap().is_none());
    device.button(true).unwrap().expect("fresh press approves")
}

fn render(device: &mut VirtualSigner) {
    let digest = device.prompt().expect("a prompt is pending").digest();
    device.set_visible_digest(Some(digest));
}

fn signed_note(approved: Approved, request_id: &str) -> SignedEvent {
    let Approved::SignResponse(response) = approved else {
        panic!("expected a NIP-46 response")
    };
    let response: Nip46Response = serde_json::from_str(&response).unwrap();
    assert_eq!(response.id, request_id);
    assert!(response.error.is_none());
    let event: SignedEvent = serde_json::from_str(&response.result.unwrap()).unwrap();
    verify_signed_event(&event).unwrap();
    event
}

#[test]
fn owner_journey() {
    let (words, expected_npub) = backup();
    let mut device = owner_device();
    device.restore(&words, "", &expected_npub).unwrap();
    assert_eq!(device.npub().as_deref(), Some(expected_npub.as_str()));
    println!("Owner-authorised version 1 booted with the expected test identity");

    let content = "The device will sign this exact note.";
    let original = request("original", note(content));
    device.usb().request(&original).unwrap();
    let Some(Prompt::Sign { event, event_id }) = device.prompt() else {
        panic!("expected the note on the virtual display")
    };
    assert_eq!(event.content, content);
    assert_eq!(event.created_at, 1_800_000_000);
    let author = event.pubkey.clone();
    device.set_visible_digest(Some(event_id));
    let replacement = request("replacement", note("A different note"));
    assert_eq!(device.usb().request(&replacement), Err(Refusal::Busy));
    let signed = signed_note(accept_after_rendering(&mut device), "original");
    assert_eq!(signed.id, hex_encode(&event_id));
    assert_eq!(signed.content, content);
    assert_eq!(signed.pubkey, author);
    let canonical = serde_json::to_vec(&json!([
        0,
        signed.pubkey,
        signed.created_at,
        signed.kind,
        signed.tags,
        signed.content
    ]))
    .unwrap();
    assert_eq!(signed.id, hex_encode(&Sha256::digest(canonical)));
    println!("Verified the signature over the frozen, displayed Nostr event");

    device.usb().upload_update(owner_image(2)).unwrap();
    assert!(
        matches!(device.prompt(), Some(Prompt::Install { version: 2, digest })
        if digest == FirmwareImage::digest(2, b"virtual program"))
    );
    render(&mut device);
    assert!(matches!(
        accept_after_rendering(&mut device),
        Approved::ImageWritten
    ));
    device.finish_update().unwrap();
    assert!(device.npub().is_none(), "new image still has to boot");
    assert_eq!(device.boot(), Ok(2));
    assert_eq!(device.npub().as_deref(), Some(expected_npub.as_str()));
    println!("Owner-authorised version 2 booted with the same identity");

    let mut replacement = VirtualSigner::provision(
        ota_pubkey_from_seed(&OTHER_OWNER),
        image(2, &OTHER_OWNER, TARGET, b"replacement program"),
    );
    assert_eq!(replacement.boot(), Ok(2));
    assert_eq!(
        replacement.usb().request(&original),
        Err(Refusal::EmptyIdentity)
    );
    replacement.restore(&words, "", &expected_npub).unwrap();
    assert_eq!(replacement.npub(), device.npub());
    replacement.usb().request(&original).unwrap();
    assert!(matches!(replacement.prompt(), Some(Prompt::Sign { .. })));
    render(&mut replacement);
    let after_recovery = signed_note(accept_after_rendering(&mut replacement), "original");
    assert_eq!(after_recovery.pubkey, author);
    println!("A second virtual device recovered the same npub and signed as that identity");
}

#[test]
fn approval_requires_a_render_and_a_fresh_button_release() {
    let mut device = restored_device();
    let request = request("note", note("This text is visible."));
    let host_approval = br#"{"id":"yes","method":"approve","params":[]}"#;
    assert_eq!(
        device.usb().request(host_approval),
        Err(Refusal::InvalidRequest)
    );
    device.usb().request(&request).unwrap();
    assert!(device.prompt().is_some());
    assert!(device.button(false).unwrap().is_none());
    assert!(device.button(true).unwrap().is_none());
    render(&mut device);
    assert!(
        device.button(true).unwrap().is_none(),
        "the prior hold does not count"
    );
    let _signed = signed_note(accept_after_rendering(&mut device), "note");
    assert!(device.button(true).unwrap().is_none());

    device.usb().request(&request).unwrap();
    render(&mut device);
    assert!(
        device.button(true).unwrap().is_none(),
        "every request needs its own press"
    );
}

#[test]
fn approval_requires_the_matching_digest_to_stay_visible() {
    let mut device = restored_device();
    let wrong_digest = {
        let mut other = restored_device();
        other
            .usb()
            .request(&request("other", note("Different note")))
            .unwrap();
        other.prompt().unwrap().digest()
    };
    let request = request("note", note("Review the complete note"));

    for obscured in [Some(wrong_digest), None] {
        device.usb().request(&request).unwrap();
        render(&mut device);
        assert!(device.button(false).unwrap().is_none());
        device.set_visible_digest(obscured);
        assert!(device.button(true).unwrap().is_none());
        assert!(device.button(false).unwrap().is_none());
        assert!(device.button(true).unwrap().is_none());
        render(&mut device);
        assert!(device.button(true).unwrap().is_none());
        let signed = signed_note(accept_after_rendering(&mut device), "note");
        assert_eq!(signed.content, "Review the complete note");
    }
}

#[test]
fn cancelled_and_rebooted_requests_have_to_be_presented_again() {
    let mut device = restored_device();
    let request = request("note", note("Pending consent"));
    for reboot in [false, true] {
        device.usb().request(&request).unwrap();
        render(&mut device);
        assert!(device.button(false).unwrap().is_none());
        if reboot {
            assert_eq!(device.boot(), Ok(1));
        } else {
            device.dismiss();
        }
        assert!(device.prompt().is_none());
        assert!(device.button(true).unwrap().is_none());
    }
}

#[test]
fn displayable_subset_rejects_unsupported_events_before_approval() {
    let mut device = restored_device();
    let invalid_events = [
        note(&"a".repeat(81)),
        note("first\nsecond"),
        note("invisible\u{200b} separator"),
        json!({ "created_at": 1, "kind": 1, "tags": [["p", "someone"]], "content": "Tagged" }),
        json!({ "created_at": 1, "kind": 3, "tags": [], "content": "Different kind" }),
        json!({ "created_at": 1, "pubkey": "other", "kind": 1, "tags": [], "content": "Different author" }),
    ];
    for event in invalid_events {
        assert_eq!(
            device.usb().request(&request("note", event)),
            Err(Refusal::UnsupportedEvent)
        );
        assert!(device.prompt().is_none());
    }
    assert_eq!(
        device.usb().request(&[b'a'; MAX_REQUEST_BYTES + 1]),
        Err(Refusal::InvalidRequest)
    );
    assert_eq!(
        device
            .usb()
            .request(&request("limit", note(&"a".repeat(80)))),
        Ok(())
    );
}

#[test]
fn boot_has_to_authenticate_the_selected_image() {
    let owner_key = ota_pubkey_from_seed(&OWNER);
    let mut device = VirtualSigner::provision(
        owner_key,
        image(1, &OTHER_OWNER, TARGET, b"foreign program"),
    );
    assert_eq!(device.boot(), Err(Refusal::InvalidFirmware));
    let (words, npub) = backup();
    assert_eq!(
        device.restore(&words, "", &npub),
        Err(Refusal::BootUnverified)
    );
    assert_eq!(
        device.usb().upload_update(owner_image(2)),
        Err(Refusal::BootUnverified)
    );

    let mut device = restored_device();
    device.flash[0].as_mut().unwrap().bytes.push(1);
    assert_eq!(device.boot(), Err(Refusal::InvalidFirmware));
    assert!(device.npub().is_none());
    assert_eq!(
        device
            .usb()
            .request(&request("note", note("Before verified boot"))),
        Err(Refusal::BootUnverified)
    );
}

#[test]
fn image_signature_binds_owner_target_content_and_version() {
    let mut device = owner_device();
    let mut bad_version = owner_image(2);
    bad_version.version = 3;
    let mut bad_bytes = owner_image(2);
    bad_bytes.bytes.push(1);
    for invalid in [
        image(2, &OTHER_OWNER, TARGET, b"foreign program"),
        image(2, &OWNER, "heltec-v4", b"wrong target"),
        image(2, &OWNER, TARGET, b""),
        bad_version,
        bad_bytes,
    ] {
        assert_eq!(
            device.usb().upload_update(invalid),
            Err(Refusal::InvalidFirmware)
        );
        assert!(device.prompt().is_none());
    }
    assert_eq!(
        device.usb().upload_update(owner_image(1)),
        Err(Refusal::VersionNotNewer)
    );
}

#[test]
fn power_loss_between_the_slot_write_and_commit_boots_the_previous_image() {
    let mut device = owner_device();
    device.usb().upload_update(owner_image(2)).unwrap();
    assert_eq!(device.finish_update(), Err(Refusal::NoUpdate));
    assert!(device.button(true).unwrap().is_none());
    render(&mut device);
    assert!(matches!(
        accept_after_rendering(&mut device),
        Approved::ImageWritten
    ));
    assert_eq!(device.boot(), Ok(1));
    assert_eq!(device.finish_update(), Err(Refusal::NoUpdate));
    assert!(device.prompt().is_none());

    device.usb().upload_update(owner_image(2)).unwrap();
    render(&mut device);
    assert!(matches!(
        accept_after_rendering(&mut device),
        Approved::ImageWritten
    ));
    device.finish_update().unwrap();
    assert_eq!(device.boot(), Ok(2));
    assert_eq!(
        device.usb().upload_update(owner_image(1)),
        Err(Refusal::VersionNotNewer)
    );
}

#[test]
fn commit_rechecks_the_exact_approved_image() {
    let mut device = owner_device();
    device.usb().upload_update(owner_image(2)).unwrap();
    render(&mut device);
    assert!(matches!(
        accept_after_rendering(&mut device),
        Approved::ImageWritten
    ));
    device.flash[1] = Some(image(
        2,
        &OWNER,
        TARGET,
        b"another valid image for version 2",
    ));
    assert_eq!(device.finish_update(), Err(Refusal::InvalidFirmware));
    assert_eq!(device.boot(), Ok(1));
}

#[test]
fn recovery_checks_the_expected_identity_and_requires_an_empty_slot() {
    let mut device = owner_device();
    let (words, expected) = backup();
    assert_eq!(
        device.restore(&words, "", "npub1unknown"),
        Err(Refusal::RecoveryMismatch)
    );
    assert!(device.npub().is_none());
    device.restore(&words, "", &expected).unwrap();
    assert_eq!(
        device.restore(&words, "", &expected),
        Err(Refusal::IdentityExists)
    );
    assert_eq!(device.npub().as_deref(), Some(expected.as_str()));
}
