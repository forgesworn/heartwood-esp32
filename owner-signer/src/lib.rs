//! Host model of a USB-only Heartwood signer with an owner-controlled boot key.

#![forbid(unsafe_code)]

pub mod fpga_boot;

use heartwood_common::derive::public_key_xonly;
use heartwood_common::encoding::encode_npub;
use heartwood_common::hex::hex_encode;
use heartwood_common::nip46::{
    build_sign_response, compute_event_id, parse_request, parse_unsigned_event_owned,
    verify_signed_event, SignedEvent, UnsignedEvent,
};
use heartwood_common::ota_sign::verify_ota_signature;
use heartwood_common::recovery_words::restore_recovery_words;
use secp256k1::{Keypair, Message, Secp256k1};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const TARGET: &str = "heartwood-owner-signer-v1";
const MAX_REQUEST_BYTES: usize = 1024;
const MAX_NOTE_BYTES: usize = 80;

#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    BootUnverified,
    Busy,
    InvalidFirmware,
    VersionNotNewer,
    NoUpdate,
    EmptyIdentity,
    IdentityExists,
    RecoveryMismatch,
    InvalidRequest,
    UnsupportedEvent,
    SigningFailed,
}

pub struct FirmwareImage {
    pub version: u64,
    pub bytes: Vec<u8>,
    pub signature: [u8; 64],
}

impl FirmwareImage {
    /// The signature covers the target, this digest, and hence the version and image.
    pub fn digest(version: u64, bytes: &[u8]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"heartwood-owner-signer-image-v1\0");
        hasher.update(version.to_be_bytes());
        hasher.update(bytes);
        hasher.finalize().into()
    }

    fn mark(&self) -> ImageMark {
        ImageMark {
            version: self.version,
            digest: Self::digest(self.version, &self.bytes),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct ImageMark {
    version: u64,
    digest: [u8; 32],
}

#[derive(Clone, Copy)]
struct BootRecord {
    slot: usize,
    image: ImageMark,
}

struct Identity {
    secret: Zeroizing<[u8; 32]>,
    public: [u8; 32],
}

struct Note {
    request_id: String,
    event: UnsignedEvent,
    event_id: [u8; 32],
}

enum Action {
    Sign(Note),
    Install(FirmwareImage, ImageMark),
}

#[derive(PartialEq, Eq)]
enum Review {
    AwaitingDisplay,
    AwaitingRelease,
    Armed,
}

struct Pending {
    action: Action,
    review: Review,
}

impl Pending {
    fn prompt(&self) -> Prompt<'_> {
        match &self.action {
            Action::Sign(note) => Prompt::Sign {
                event: &note.event,
                event_id: note.event_id,
            },
            Action::Install(_, mark) => Prompt::Install {
                version: mark.version,
                digest: mark.digest,
            },
        }
    }
}

/// Reserved for the simulated device display. Each view refers to a frozen action.
#[derive(Debug)]
pub enum Prompt<'a> {
    Sign {
        event: &'a UnsignedEvent,
        event_id: [u8; 32],
    },
    Install {
        version: u64,
        digest: [u8; 32],
    },
}

impl Prompt<'_> {
    pub fn digest(&self) -> [u8; 32] {
        match self {
            Self::Sign { event_id, .. } => *event_id,
            Self::Install { digest, .. } => *digest,
        }
    }
}

#[derive(Debug)]
pub enum Approved {
    SignResponse(String),
    ImageWritten,
}

pub struct VirtualSigner {
    owner_update_key: [u8; 32],
    flash: [Option<FirmwareImage>; 2],
    // The BootRecord models protected persistent state with atomic writes.
    selected: BootRecord,
    staged: Option<BootRecord>,
    booted: bool,
    identity: Option<Identity>,
    pending: Option<Pending>,
}

impl VirtualSigner {
    /// Simulate an owner enrolling a public update key and an initial image locally.
    pub fn provision(owner_update_key: [u8; 32], initial_image: FirmwareImage) -> Self {
        let selected = BootRecord {
            slot: 0,
            image: initial_image.mark(),
        };
        Self {
            owner_update_key,
            flash: [Some(initial_image), None],
            selected,
            staged: None,
            booted: false,
            identity: None,
            pending: None,
        }
    }

    /// Discard volatile approvals and verify the selected slot again on every boot.
    pub fn boot(&mut self) -> Result<u64, Refusal> {
        self.booted = false;
        self.pending = None;
        self.staged = None;
        self.verify_record(self.selected)?;
        self.booted = true;
        Ok(self.selected.image.version)
    }

    pub fn usb(&mut self) -> Usb<'_> {
        Usb(self)
    }

    pub fn npub(&self) -> Option<String> {
        let identity = self.identity.as_ref()?;
        self.booted.then(|| encode_npub(&identity.public))
    }

    /// Simulate local entry of typed Heartwood recovery words and the expected identity.
    pub fn restore(
        &mut self,
        words: &str,
        passphrase: &str,
        expected_npub: &str,
    ) -> Result<(), Refusal> {
        self.require_idle()?;
        if self.identity.is_some() {
            return Err(Refusal::IdentityExists);
        }
        let restored =
            restore_recovery_words(words, passphrase).map_err(|_| Refusal::RecoveryMismatch)?;
        let public = public_key_xonly(&restored.secret).map_err(|_| Refusal::RecoveryMismatch)?;
        if encode_npub(&public) != expected_npub {
            return Err(Refusal::RecoveryMismatch);
        }
        self.identity = Some(Identity {
            secret: restored.secret,
            public,
        });
        Ok(())
    }

    /// Read the frozen action for rendering. Reading it has no effect on approval.
    pub fn prompt(&self) -> Option<Prompt<'_>> {
        self.pending.as_ref().map(Pending::prompt)
    }

    /// The trusted display reports its digest after a complete draw, and clears it
    /// before taking the card off screen or if drawing fails.
    pub fn set_visible_digest(&mut self, visible: Option<[u8; 32]>) {
        let Some(pending) = self.pending.as_mut() else {
            return;
        };
        if visible != Some(pending.prompt().digest()) {
            pending.review = Review::AwaitingDisplay;
        } else if pending.review == Review::AwaitingDisplay {
            pending.review = Review::AwaitingRelease;
        }
    }

    /// Device-local cancellation covers dismissal and expiry of the displayed card.
    pub fn dismiss(&mut self) {
        self.pending = None;
    }

    /// Sample the device's debounced button. Every card requires a release after rendering.
    pub fn button(&mut self, down: bool) -> Result<Option<Approved>, Refusal> {
        let Some(pending) = self.pending.as_mut() else {
            return Ok(None);
        };
        if !down && pending.review == Review::AwaitingRelease {
            pending.review = Review::Armed;
        }
        if !down || pending.review != Review::Armed {
            return Ok(None);
        }
        let pending = self.pending.take().expect("an armed request is pending");
        let result = match pending.action {
            Action::Sign(note) => {
                let identity = self.identity.as_ref().ok_or(Refusal::EmptyIdentity)?;
                Approved::SignResponse(sign_note(note, identity)?)
            }
            Action::Install(image, mark) => {
                let slot = 1 - self.selected.slot;
                self.flash[slot] = Some(image);
                self.staged = Some(BootRecord { slot, image: mark });
                Approved::ImageWritten
            }
        };
        Ok(Some(result))
    }

    /// Model readback and an atomic selector write after the alternate slot completes.
    pub fn finish_update(&mut self) -> Result<(), Refusal> {
        let record = self.staged.take().ok_or(Refusal::NoUpdate)?;
        self.verify_record(record)?;
        self.selected = record;
        self.booted = false;
        Ok(())
    }

    fn verify_record(&self, record: BootRecord) -> Result<(), Refusal> {
        let image = self.flash[record.slot]
            .as_ref()
            .ok_or(Refusal::InvalidFirmware)?;
        let actual = image.mark();
        if actual != record.image {
            return Err(Refusal::InvalidFirmware);
        }
        self.verify_image(image, actual)
    }

    fn verify_image(&self, image: &FirmwareImage, mark: ImageMark) -> Result<(), Refusal> {
        if mark.version == 0
            || image.bytes.is_empty()
            || !verify_ota_signature(
                &self.owner_update_key,
                TARGET,
                &mark.digest,
                &image.signature,
            )
        {
            return Err(Refusal::InvalidFirmware);
        }
        Ok(())
    }

    fn require_idle(&self) -> Result<(), Refusal> {
        if !self.booted {
            return Err(Refusal::BootUnverified);
        }
        if self.pending.is_some() || self.staged.is_some() {
            return Err(Refusal::Busy);
        }
        Ok(())
    }
}

/// The virtual cable can deliver bytes and images to review.
pub struct Usb<'a>(&'a mut VirtualSigner);

impl Usb<'_> {
    pub fn request(&mut self, bytes: &[u8]) -> Result<(), Refusal> {
        self.0.require_idle()?;
        let identity = self.0.identity.as_ref().ok_or(Refusal::EmptyIdentity)?;
        if bytes.len() > MAX_REQUEST_BYTES {
            return Err(Refusal::InvalidRequest);
        }
        let request = parse_request(bytes).map_err(|_| Refusal::InvalidRequest)?;
        if request.method != "sign_event"
            || request.params.len() != 1
            || request.id.is_empty()
            || request.heartwood.is_some()
            || request.legacy_client_pubkey.is_some()
        {
            return Err(Refusal::InvalidRequest);
        }
        let mut event =
            parse_unsigned_event_owned(request.params).map_err(|_| Refusal::InvalidRequest)?;
        let public = hex_encode(&identity.public);
        if event.kind != 1
            || !event.tags.is_empty()
            || event.content.is_empty()
            || event.content.len() > MAX_NOTE_BYTES
            || !event
                .content
                .bytes()
                .all(|byte| (b' '..=b'~').contains(&byte))
            || (!event.pubkey.is_empty() && event.pubkey != public)
        {
            return Err(Refusal::UnsupportedEvent);
        }
        event.pubkey = public;
        let event_id = compute_event_id(&event);
        self.0.pending = Some(Pending {
            action: Action::Sign(Note {
                request_id: request.id,
                event,
                event_id,
            }),
            review: Review::AwaitingDisplay,
        });
        Ok(())
    }

    pub fn upload_update(&mut self, image: FirmwareImage) -> Result<(), Refusal> {
        self.0.require_idle()?;
        let mark = image.mark();
        self.0.verify_image(&image, mark)?;
        if mark.version <= self.0.selected.image.version {
            return Err(Refusal::VersionNotNewer);
        }
        self.0.pending = Some(Pending {
            action: Action::Install(image, mark),
            review: Review::AwaitingDisplay,
        });
        Ok(())
    }
}

fn sign_note(note: Note, identity: &Identity) -> Result<String, Refusal> {
    let secp = Secp256k1::signing_only();
    let mut pair =
        Keypair::from_seckey_slice(&secp, &*identity.secret).map_err(|_| Refusal::SigningFailed)?;
    // Synthetic host fixtures use deterministic signatures. The physical signer needs entropy.
    let signature = secp.sign_schnorr_no_aux_rand(&Message::from_digest(note.event_id), &pair);
    pair.non_secure_erase();
    let event = SignedEvent {
        id: hex_encode(&note.event_id),
        pubkey: note.event.pubkey,
        created_at: note.event.created_at,
        kind: note.event.kind,
        tags: note.event.tags,
        content: note.event.content,
        sig: hex_encode(signature.as_ref()),
    };
    verify_signed_event(&event).map_err(|_| Refusal::SigningFailed)?;
    build_sign_response(&note.request_id, &event).map_err(|_| Refusal::SigningFailed)
}

#[cfg(test)]
mod tests;
