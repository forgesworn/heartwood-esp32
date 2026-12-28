//! Host model of a boot supervisor outside the FPGA. The host can replace
//! configuration flash, but only the supervisor can write its boot journal.

use heartwood_common::ota_sign::verify_ota_signature;
use sha2::{Digest, Sha256};

use crate::{FirmwareImage, ImageMark};

pub const FPGA_TARGET: &str = "heartwood-fpga-ice40-peripheral-v1";
pub const MAX_BITSTREAM_BYTES: usize = 256 * 1024;

/// A/B configuration flash outside the supervisor's trust boundary.
pub type ConfigurationFlash = [Option<FirmwareImage>; 2];

/// Pins controlled and sampled by the supervisor. These signals never come
/// from the host's repair protocol.
pub trait ConfigurationPort {
    /// Hold the FPGA in reset. A new attempt can clear latched power faults
    /// while reset is asserted and the rails are stable.
    fn hold_reset(&mut self);
    /// Power is good and the hardware monitor has recorded no power loss
    /// since arming this configuration attempt.
    fn power_good(&self) -> bool;
    fn done(&self) -> bool;

    /// Enter peripheral mode and transfer all bytes and required trailing
    /// clocks. Return false on a transfer failure or timeout.
    fn load(&mut self, bitstream: &[u8]) -> bool;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootError {
    OwnerFingerprintMismatch,
    JournalInvalid,
    JournalWriteFailed,
    InvalidImage,
    ImageNotCommitted,
    Rollback,
    ConfigurationFailed,
    WrongMode,
    RepairAlreadyStaged,
}

struct Snapshot {
    mark: ImageMark,
    bytes: Vec<u8>,
}

struct StagedRepair {
    slot: usize,
    mark: ImageMark,
}

enum State {
    Locked,
    Verified(Snapshot),
    Running,
    Recovery(Option<StagedRepair>),
}

pub struct Supervisor {
    owner_key: [u8; 32],
    journal: Journal,
    state: State,
}

impl Supervisor {
    /// Provision a new supervisor with no identity. The expected fingerprint
    /// comes from local owner verification, independently of the image sender.
    pub fn enrol_locally(
        owner_key: [u8; 32],
        expected_fingerprint: [u8; 32],
        initial: FirmwareImage,
        flash: &mut ConfigurationFlash,
    ) -> Result<Self, BootError> {
        if owner_fingerprint(&owner_key) != expected_fingerprint {
            return Err(BootError::OwnerFingerprintMismatch);
        }
        let mark = authenticate(&owner_key, &initial)?;
        flash[0] = Some(initial);
        let mut journal = Journal::empty();
        journal.commit(0, &owner_key, mark)?;
        Ok(Self {
            owner_key,
            journal,
            state: State::Locked,
        })
    }

    pub fn minimum_version(&self) -> Result<u64, BootError> {
        Ok(self.journal.selected(&self.owner_key)?.1.version)
    }

    /// This drives the signer interlock and the approval RTL's boot input.
    pub fn signer_enabled(&self) -> bool {
        matches!(self.state, State::Running)
    }

    pub fn reset(&mut self, port: &mut impl ConfigurationPort) {
        self.state = State::Locked;
        port.hold_reset();
    }

    /// The board latches loss of CDONE or power-good and drops the physical
    /// interlock. A returning high level cannot restart signing.
    pub fn configuration_lost(&mut self, port: &mut impl ConfigurationPort) {
        if self.signer_enabled() {
            self.reset(port);
        }
    }

    pub fn verify_boot(
        &mut self,
        flash: &ConfigurationFlash,
        port: &mut impl ConfigurationPort,
    ) -> Result<(), BootError> {
        if matches!(self.state, State::Recovery(_)) {
            return Err(BootError::WrongMode);
        }
        self.reset(port);
        let (slot, mark) = self.journal.selected(&self.owner_key)?;
        self.state = State::Verified(snapshot(flash, slot, &self.owner_key, mark)?);
        Ok(())
    }

    pub fn configure(&mut self, port: &mut impl ConfigurationPort) -> Result<u64, BootError> {
        let State::Verified(image) = &self.state else {
            return Err(BootError::WrongMode);
        };
        let version = image.mark.version;
        let result = transfer(port, &image.bytes);
        self.state = State::Locked;
        result?;
        self.state = State::Running;
        Ok(version)
    }

    /// The board's dedicated local recovery control calls this entry point.
    pub fn enter_recovery_locally(&mut self, port: &mut impl ConfigurationPort) {
        self.reset(port);
        self.state = State::Recovery(None);
    }

    pub fn stage_repair(
        &mut self,
        flash: &mut ConfigurationFlash,
        image: FirmwareImage,
    ) -> Result<(), BootError> {
        let State::Recovery(staged) = &mut self.state else {
            return Err(BootError::WrongMode);
        };
        if staged.is_some() {
            return Err(BootError::RepairAlreadyStaged);
        }
        let (active, accepted) = self.journal.selected(&self.owner_key)?;
        let mark = authenticate(&self.owner_key, &image)?;
        if mark.version < accepted.version {
            return Err(BootError::Rollback);
        }
        let slot = if mark.version == accepted.version {
            if mark != accepted {
                return Err(BootError::ImageNotCommitted);
            }
            active
        } else {
            1 - active
        };
        flash[slot] = Some(image);
        *staged = Some(StagedRepair { slot, mark });
        Ok(())
    }

    /// Recheck what was written and trial the configuration with the signer
    /// closed. A normal authenticated boot is required after every repair.
    pub fn confirm_repair(
        &mut self,
        flash: &ConfigurationFlash,
        port: &mut impl ConfigurationPort,
    ) -> Result<u64, BootError> {
        let State::Recovery(staged) = &mut self.state else {
            return Err(BootError::WrongMode);
        };
        let staged = staged.take().ok_or(BootError::WrongMode)?;
        let (active, _) = self.journal.selected(&self.owner_key)?;
        let image = snapshot(flash, staged.slot, &self.owner_key, staged.mark)?;
        transfer(port, &image.bytes)?;
        port.hold_reset();
        if staged.slot != active {
            self.journal
                .commit(staged.slot, &self.owner_key, image.mark)?;
        }
        Ok(image.mark.version)
    }
}

pub fn owner_fingerprint(key: &[u8; 32]) -> [u8; 32] {
    Sha256::digest(key).into()
}

fn authenticate(key: &[u8; 32], image: &FirmwareImage) -> Result<ImageMark, BootError> {
    if image.version == 0 || image.bytes.is_empty() || image.bytes.len() > MAX_BITSTREAM_BYTES {
        return Err(BootError::InvalidImage);
    }
    let mark = image.mark();
    if !verify_ota_signature(key, FPGA_TARGET, &mark.digest, &image.signature) {
        return Err(BootError::InvalidImage);
    }
    Ok(mark)
}

fn snapshot(
    flash: &ConfigurationFlash,
    slot: usize,
    key: &[u8; 32],
    expected: ImageMark,
) -> Result<Snapshot, BootError> {
    let image = flash[slot].as_ref().ok_or(BootError::ImageNotCommitted)?;
    if image.bytes.len() > MAX_BITSTREAM_BYTES {
        return Err(BootError::InvalidImage);
    }
    // Authenticate the private snapshot, then feed these same bytes to the
    // FPGA. The external slot can change between verification and loading.
    let copy = FirmwareImage {
        version: image.version,
        bytes: image.bytes.clone(),
        signature: image.signature,
    };
    let mark = authenticate(key, &copy)?;
    if mark != expected {
        return Err(BootError::ImageNotCommitted);
    }
    Ok(Snapshot {
        mark,
        bytes: copy.bytes,
    })
}

fn transfer(port: &mut impl ConfigurationPort, bytes: &[u8]) -> Result<(), BootError> {
    port.hold_reset();
    if !port.power_good() || port.done() || !port.load(bytes) || !port.power_good() || !port.done()
    {
        port.hold_reset();
        return Err(BootError::ConfigurationFailed);
    }
    Ok(())
}

// Bank N records the version and digest accepted for flash slot N. An atomic
// marker keeps a partially written inactive bank out of the boot selection.
const EMPTY: u8 = 0xff;
const WRITING: u8 = 0x55;
const COMMITTED: u8 = 0xaa;
const BODY_END: usize = 1 + 8 + 32;
const RECORD_LEN: usize = BODY_END + 32;

struct Journal {
    banks: [[u8; RECORD_LEN]; 2],
    #[cfg(test)]
    writes_before_cut: Option<usize>,
}

impl Journal {
    fn empty() -> Self {
        Self {
            banks: [[EMPTY; RECORD_LEN]; 2],
            #[cfg(test)]
            writes_before_cut: None,
        }
    }

    fn selected(&self, key: &[u8; 32]) -> Result<(usize, ImageMark), BootError> {
        let a = self.read(0, key)?;
        let b = self.read(1, key)?;
        match (a, b) {
            (Some(a), Some(b)) if a.version == b.version => Err(BootError::JournalInvalid),
            (Some(a), Some(b)) if a.version > b.version => Ok((0, a)),
            (_, Some(b)) => Ok((1, b)),
            (Some(a), None) => Ok((0, a)),
            (None, None) => Err(BootError::JournalInvalid),
        }
    }

    fn read(&self, slot: usize, key: &[u8; 32]) -> Result<Option<ImageMark>, BootError> {
        let bank = &self.banks[slot];
        match bank[0] {
            EMPTY if bank.iter().all(|&byte| byte == EMPTY) => Ok(None),
            WRITING => Ok(None),
            COMMITTED => {
                let mark = ImageMark {
                    version: u64::from_be_bytes(bank[1..9].try_into().expect("version field")),
                    digest: bank[9..BODY_END].try_into().expect("digest field"),
                };
                if mark.version == 0 || bank != &encode_record(slot, key, mark) {
                    return Err(BootError::JournalInvalid);
                }
                Ok(Some(mark))
            }
            _ => Err(BootError::JournalInvalid),
        }
    }

    fn commit(&mut self, slot: usize, key: &[u8; 32], mark: ImageMark) -> Result<(), BootError> {
        let record = encode_record(slot, key, mark);
        // Invalidate the old record in this bank before changing any body byte.
        self.write_byte(slot, 0, WRITING)?;
        if self.banks[slot][0] != WRITING {
            return Err(BootError::JournalWriteFailed);
        }
        for (offset, &byte) in record.iter().enumerate().skip(1) {
            self.write_byte(slot, offset, byte)?;
        }
        if self.banks[slot][0] != WRITING || self.banks[slot][1..] != record[1..] {
            return Err(BootError::JournalWriteFailed);
        }
        self.write_byte(slot, 0, COMMITTED)?;
        if self.banks[slot] != record {
            return Err(BootError::JournalWriteFailed);
        }
        Ok(())
    }

    fn write_byte(&mut self, slot: usize, offset: usize, byte: u8) -> Result<(), BootError> {
        #[cfg(test)]
        if let Some(remaining) = &mut self.writes_before_cut {
            *remaining = remaining
                .checked_sub(1)
                .ok_or(BootError::JournalWriteFailed)?;
        }
        self.banks[slot][offset] = byte;
        Ok(())
    }
}

fn encode_record(slot: usize, key: &[u8; 32], mark: ImageMark) -> [u8; RECORD_LEN] {
    let mut record = [0; RECORD_LEN];
    record[0] = COMMITTED;
    record[1..9].copy_from_slice(&mark.version.to_be_bytes());
    record[9..BODY_END].copy_from_slice(&mark.digest);
    let mut checksum = Sha256::new();
    checksum.update(b"heartwood-fpga-boot-record-v1\0");
    checksum.update([slot as u8]);
    checksum.update(key);
    checksum.update(&record[1..BODY_END]);
    record[BODY_END..].copy_from_slice(&checksum.finalize());
    record
}

#[cfg(test)]
mod tests;
