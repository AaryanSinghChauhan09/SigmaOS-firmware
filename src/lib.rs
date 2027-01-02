#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-3.0-or-later
//! SigmaOS-firmware — firmware interfaces and detection.
//!
//! Pure data models (UEFI tables, BIOS regions, TPM state, secure
//! boot enums) plus a real sysfs backend (`sysfs` module) that reads
//! `/sys/firmware/efi`, DMI identification, microcode revision, and
//! the SecureBoot efivar.

pub mod bios;
pub mod secureboot;
pub mod sysfs;
pub mod tpm;
pub mod uefi;
pub mod volume;

pub use bios::{BiosChecksum, BiosRegion};
pub use secureboot::{DbEntry, SecureBootState};
pub use sysfs::{known_board_from_compatible, BiosInfo, Sysfs};
pub use tpm::{TpmPcr, TpmState, TpmVersion};
pub use uefi::{UefiProtocol, UefiTable};
pub use volume::{FirmwareVolume, FvBlock};
