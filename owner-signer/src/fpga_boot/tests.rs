use heartwood_common::ota_sign::{ota_pubkey_from_seed, sign_ota_digest};

use super::*;

const OWNER: [u8; 32] = [11; 32];
const OTHER_OWNER: [u8; 32] = [12; 32];
const V1: &[u8] = b"configuration one";
const V2: &[u8] = b"configuration two";
const V3: &[u8] = b"configuration three";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum PortFault {
    #[default]
    None,
    StaleDone,
    NeverDone,
    IncompleteTransfer,
    BriefPowerLoss,
}

#[derive(Default)]
struct Fpga {
    fault: PortFault,
    done: bool,
    power_loss_latched: bool,
    loads: Vec<Vec<u8>>,
}

impl ConfigurationPort for Fpga {
    fn hold_reset(&mut self) {
        self.done = self.fault == PortFault::StaleDone;
        self.power_loss_latched = false;
    }

    fn power_good(&self) -> bool {
        !self.power_loss_latched
    }

    fn done(&self) -> bool {
        self.done
    }

    fn load(&mut self, bitstream: &[u8]) -> bool {
        self.loads.push(bitstream.to_vec());
        self.done = self.fault != PortFault::NeverDone;
        self.power_loss_latched = self.fault == PortFault::BriefPowerLoss;
        self.fault != PortFault::IncompleteTransfer
    }
}

fn signed(seed: &[u8; 32], target: &str, version: u64, bytes: &[u8]) -> FirmwareImage {
    FirmwareImage {
        version,
        bytes: bytes.to_vec(),
        signature: sign_ota_digest(seed, target, &FirmwareImage::digest(version, bytes)),
    }
}

fn image(version: u64, bytes: &[u8]) -> FirmwareImage {
    signed(&OWNER, FPGA_TARGET, version, bytes)
}

fn device() -> (Supervisor, ConfigurationFlash, Fpga) {
    let mut flash = [None, None];
    let key = ota_pubkey_from_seed(&OWNER);
    let supervisor =
        Supervisor::enrol_locally(key, owner_fingerprint(&key), image(1, V1), &mut flash)
            .expect("fixture enrolment");
    (supervisor, flash, Fpga::default())
}

fn commit_v2(supervisor: &mut Supervisor, flash: &mut ConfigurationFlash, port: &mut Fpga) {
    supervisor.enter_recovery_locally(port);
    supervisor.stage_repair(flash, image(2, V2)).unwrap();
    assert_eq!(supervisor.confirm_repair(flash, port), Ok(2));
    assert!(!supervisor.signer_enabled());
    assert!(!port.done());
    supervisor.reset(port);
}

#[test]
fn enrolment_checks_the_locally_selected_owner_fingerprint() {
    let mut flash = [None, None];
    let expected = owner_fingerprint(&ota_pubkey_from_seed(&OWNER));
    let other_key = ota_pubkey_from_seed(&OTHER_OWNER);
    let foreign = signed(&OTHER_OWNER, FPGA_TARGET, 1, V1);
    assert!(matches!(
        Supervisor::enrol_locally(other_key, expected, foreign, &mut flash),
        Err(BootError::OwnerFingerprintMismatch)
    ));
    assert!(flash.iter().all(Option::is_none));
}

#[test]
fn boot_checks_signature_target_version_and_size_before_configuring() {
    let (mut supervisor, mut flash, mut port) = device();
    let mut changed_version = image(1, V1);
    changed_version.version = 2;
    let mut changed_bytes = image(1, V1);
    changed_bytes.bytes[0] ^= 1;
    for candidate in [
        signed(&OTHER_OWNER, FPGA_TARGET, 1, V1),
        signed(&OWNER, crate::TARGET, 1, V1),
        changed_version,
        changed_bytes,
        image(0, V1),
        image(1, b""),
        image(1, &vec![0; MAX_BITSTREAM_BYTES + 1]),
    ] {
        flash[0] = Some(candidate);
        assert_eq!(
            supervisor.verify_boot(&flash, &mut port),
            Err(BootError::InvalidImage)
        );
        assert_eq!(supervisor.configure(&mut port), Err(BootError::WrongMode));
        assert!(!supervisor.signer_enabled());
    }
    flash[0] = Some(image(2, V2));
    assert_eq!(
        supervisor.verify_boot(&flash, &mut port),
        Err(BootError::ImageNotCommitted)
    );
    assert!(port.loads.is_empty());
}

#[test]
fn configuration_uses_the_verified_snapshot_and_loss_requires_a_new_boot() {
    let (mut supervisor, mut flash, mut port) = device();
    assert!(!supervisor.signer_enabled());
    supervisor.verify_boot(&flash, &mut port).unwrap();
    assert!(!supervisor.signer_enabled());
    flash[0] = Some(signed(&OTHER_OWNER, FPGA_TARGET, 1, b"host substitution"));
    assert_eq!(supervisor.configure(&mut port), Ok(1));
    assert_eq!(port.loads, [V1]);
    assert!(supervisor.signer_enabled());

    port.done = false;
    supervisor.configuration_lost(&mut port);
    port.done = true;
    assert!(!supervisor.signer_enabled());
    assert_eq!(supervisor.configure(&mut port), Err(BootError::WrongMode));
    assert_eq!(
        supervisor.verify_boot(&flash, &mut port),
        Err(BootError::InvalidImage)
    );

    flash[0] = Some(image(1, V1));
    supervisor.verify_boot(&flash, &mut port).unwrap();
    supervisor.reset(&mut port);
    assert_eq!(supervisor.configure(&mut port), Err(BootError::WrongMode));
    assert!(!supervisor.signer_enabled());
}

#[test]
fn no_signing_on_stale_or_failed_configuration() {
    for fault in [
        PortFault::StaleDone,
        PortFault::NeverDone,
        PortFault::IncompleteTransfer,
        PortFault::BriefPowerLoss,
    ] {
        let (mut supervisor, flash, mut port) = device();
        port.fault = fault;
        supervisor.verify_boot(&flash, &mut port).unwrap();
        assert_eq!(
            supervisor.configure(&mut port),
            Err(BootError::ConfigurationFailed)
        );
        assert!(!supervisor.signer_enabled(), "{fault:?}");
        if fault == PortFault::StaleDone {
            assert!(port.loads.is_empty());
        }
        assert_eq!(supervisor.configure(&mut port), Err(BootError::WrongMode));
    }
}

#[test]
fn damaged_active_slot_requires_local_signed_repair_at_the_floor_or_higher() {
    let (mut supervisor, mut flash, mut port) = device();
    commit_v2(&mut supervisor, &mut flash, &mut port);
    flash[1] = None;
    assert_eq!(
        supervisor.verify_boot(&flash, &mut port),
        Err(BootError::ImageNotCommitted)
    );
    assert!(!supervisor.signer_enabled());
    assert_eq!(supervisor.minimum_version(), Ok(2));
    assert_eq!(
        supervisor.stage_repair(&mut flash, image(2, V2)),
        Err(BootError::WrongMode)
    );

    supervisor.enter_recovery_locally(&mut port);
    assert_eq!(
        supervisor.stage_repair(&mut flash, image(1, V1)),
        Err(BootError::Rollback)
    );
    assert_eq!(
        supervisor.stage_repair(&mut flash, image(2, b"different owner-signed version two")),
        Err(BootError::ImageNotCommitted)
    );
    let foreign = signed(&OTHER_OWNER, FPGA_TARGET, 3, V3);
    assert_eq!(
        supervisor.stage_repair(&mut flash, foreign),
        Err(BootError::InvalidImage)
    );
    let records_before = supervisor.journal.banks;
    supervisor.stage_repair(&mut flash, image(2, V2)).unwrap();
    assert_eq!(supervisor.confirm_repair(&flash, &mut port), Ok(2));
    assert_eq!(supervisor.journal.banks, records_before);
    assert!(!supervisor.signer_enabled());

    supervisor.reset(&mut port);
    supervisor.verify_boot(&flash, &mut port).unwrap();
    assert_eq!(supervisor.configure(&mut port), Ok(2));
    assert_eq!(port.loads.last().unwrap(), V2);
    assert!(supervisor.signer_enabled());

    flash[1] = None;
    supervisor.enter_recovery_locally(&mut port);
    supervisor.stage_repair(&mut flash, image(3, V3)).unwrap();
    assert_eq!(supervisor.minimum_version(), Ok(2));
    assert_eq!(supervisor.confirm_repair(&flash, &mut port), Ok(3));
    assert_eq!(supervisor.minimum_version(), Ok(3));
    assert!(!supervisor.signer_enabled());
    assert_eq!(
        supervisor.stage_repair(&mut flash, image(2, V2)),
        Err(BootError::Rollback)
    );
    supervisor.reset(&mut port);
    supervisor.verify_boot(&flash, &mut port).unwrap();
    assert_eq!(supervisor.configure(&mut port), Ok(3));
    assert_eq!(port.loads.last().unwrap(), V3);
    assert!(supervisor.signer_enabled());
}

#[test]
fn interrupted_flash_or_failed_trial_leaves_the_old_selection() {
    let (mut supervisor, mut flash, mut port) = device();
    supervisor.verify_boot(&flash, &mut port).unwrap();
    supervisor.configure(&mut port).unwrap();
    supervisor.enter_recovery_locally(&mut port);
    assert!(!supervisor.signer_enabled());
    supervisor.stage_repair(&mut flash, image(2, V2)).unwrap();
    assert_eq!(
        supervisor.verify_boot(&flash, &mut port),
        Err(BootError::WrongMode)
    );
    assert_eq!(
        supervisor.stage_repair(&mut flash, image(3, V3)),
        Err(BootError::RepairAlreadyStaged)
    );

    flash[1] = Some(image(2, b"valid signature over a different written image"));
    assert_eq!(
        supervisor.confirm_repair(&flash, &mut port),
        Err(BootError::ImageNotCommitted)
    );
    supervisor.stage_repair(&mut flash, image(2, V2)).unwrap();
    flash[1].as_mut().unwrap().bytes.truncate(3);
    assert_eq!(
        supervisor.confirm_repair(&flash, &mut port),
        Err(BootError::InvalidImage)
    );
    supervisor.stage_repair(&mut flash, image(2, V2)).unwrap();
    port.fault = PortFault::NeverDone;
    assert_eq!(
        supervisor.confirm_repair(&flash, &mut port),
        Err(BootError::ConfigurationFailed)
    );
    assert_eq!(supervisor.minimum_version(), Ok(1));
    assert!(!supervisor.signer_enabled());

    port.fault = PortFault::None;
    supervisor.reset(&mut port);
    supervisor.verify_boot(&flash, &mut port).unwrap();
    assert_eq!(supervisor.configure(&mut port), Ok(1));
}

#[test]
fn every_byte_boundary_in_the_reused_journal_bank_is_power_cut_safe() {
    let writes_in_commit = RECORD_LEN + 1;
    for cut_after in 0..=writes_in_commit {
        let (mut supervisor, mut flash, mut port) = device();
        commit_v2(&mut supervisor, &mut flash, &mut port);
        supervisor.enter_recovery_locally(&mut port);
        supervisor.stage_repair(&mut flash, image(3, V3)).unwrap();
        // Update three reuses the bank that previously carried version one.
        supervisor.journal.writes_before_cut = Some(cut_after);
        let result = supervisor.confirm_repair(&flash, &mut port);
        let (expected, expected_bytes) = if cut_after < writes_in_commit {
            assert_eq!(
                result,
                Err(BootError::JournalWriteFailed),
                "cut after {cut_after} bytes"
            );
            (2, V2)
        } else {
            assert_eq!(result, Ok(3));
            (3, V3)
        };
        assert!(!supervisor.signer_enabled());
        supervisor.reset(&mut port);
        assert_eq!(supervisor.minimum_version(), Ok(expected));
        supervisor.verify_boot(&flash, &mut port).unwrap();
        assert_eq!(supervisor.configure(&mut port), Ok(expected));
        assert_eq!(port.loads.last().unwrap(), expected_bytes);
        assert!(supervisor.signer_enabled());
    }
    println!(
        "Verified {} power-cut boundaries in a journal commit",
        writes_in_commit + 1
    );
}

#[test]
fn every_single_bit_error_in_the_latest_record_locks_the_signer() {
    let (mut supervisor, mut flash, mut port) = device();
    commit_v2(&mut supervisor, &mut flash, &mut port);
    let accepted = supervisor.journal.banks[1];
    for (offset, byte) in accepted.into_iter().enumerate() {
        for bit in 0..8 {
            supervisor.journal.banks[1][offset] = byte ^ (1 << bit);
            assert_eq!(
                supervisor.verify_boot(&flash, &mut port),
                Err(BootError::JournalInvalid),
                "offset {offset}, bit {bit}"
            );
            assert_eq!(supervisor.minimum_version(), Err(BootError::JournalInvalid));
            assert!(!supervisor.signer_enabled());
        }
        supervisor.journal.banks[1][offset] = byte;
    }
}
