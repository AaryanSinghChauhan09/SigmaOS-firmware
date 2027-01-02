// SPDX-License-Identifier: GPL-3.0-or-later
//! Real sysfs/efivarfs firmware detection.
//!
//! Reads `/sys/firmware/efi`, `/sys/class/dmi/id`, and CPU microcode
//! revision from sysfs. Secure Boot state is read from the
//! `SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c` efivar when
//! readable (efivars are typically root-only). All paths are
//! overridable via `SIGMAOS_SYSFS_ROOT` for testing.

use std::path::{Path, PathBuf};

use crate::secureboot::SecureBootState;

/// Sysfs root handle.
pub struct Sysfs {
    root: PathBuf,
}

/// DMI/SMBIOS identification strings.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BiosInfo {
    pub vendor: String,
    pub version: String,
    pub date: String,
    pub release: String,
}

impl Sysfs {
    /// Real root `/sys`; `SIGMAOS_SYSFS_ROOT` overrides (tests).
    pub fn new() -> Self {
        let root = std::env::var_os("SIGMAOS_SYSFS_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/sys"));
        Self { root }
    }

    pub fn with_root(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn read_trim(&self, rel: &str) -> Option<String> {
        std::fs::read_to_string(self.root.join(rel))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    /// True when the kernel booted via UEFI (efivars/efivarfs present).
    pub fn is_uefi(&self) -> bool {
        self.root.join("firmware/efi").is_dir() || self.root.join("firmware/efi/efivars").is_dir()
    }

    /// DMI BIOS identification from `/sys/class/dmi/id`.
    pub fn bios_info(&self) -> BiosInfo {
        let dmi = "class/dmi/id";
        BiosInfo {
            vendor: self
                .read_trim(&format!("{dmi}/bios_vendor"))
                .unwrap_or_default(),
            version: self
                .read_trim(&format!("{dmi}/bios_version"))
                .unwrap_or_default(),
            date: self
                .read_trim(&format!("{dmi}/bios_date"))
                .unwrap_or_default(),
            release: self
                .read_trim(&format!("{dmi}/board_vendor"))
                .map(|v| {
                    format!(
                        "{v} {}",
                        self.read_trim(&format!("{dmi}/board_name"))
                            .unwrap_or_default()
                    )
                })
                .unwrap_or_default(),
        }
    }

    /// CPU microcode revision (e.g. `0x8001234`) from cpu0, empty if
    /// the kernel doesn't expose it.
    pub fn microcode_version(&self) -> Option<String> {
        self.read_trim("devices/system/cpu/cpu0/microcode/version")
    }

    /// efivar entry names under efivarfs (values not read — they are
    /// binary and often root-only).
    pub fn efivars(&self) -> Vec<String> {
        let dir = self.root.join("firmware/efi/efivars");
        let mut names = Vec::new();
        if let Ok(rd) = std::fs::read_dir(&dir) {
            for ent in rd.flatten() {
                names.push(ent.file_name().to_string_lossy().into_owned());
            }
        }
        names.sort();
        names
    }

    const SECUREBOOT_VAR: &'static str = "SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c";

    /// Secure Boot state from efivarfs. The boolean efivar stores
    /// `0x01`/`0x00` after the 4-byte attributes header. Unreadable or
    /// absent var reports `Disabled` (not enforcing); callers needing
    /// the raw byte can use [`Self::secureboot_raw`].
    pub fn secureboot_state(&self) -> SecureBootState {
        match self.secureboot_raw() {
            Some(1) => SecureBootState::Enabled,
            Some(0) => SecureBootState::Disabled,
            _ => SecureBootState::Disabled, // var absent/unreadable → not enforcing
        }
    }

    /// Raw first byte of the SecureBoot efivar, if readable.
    /// efivarfs files are `<attr-4bytes><value>`; value byte 0 is the
    /// flag for boolean vars.
    pub fn secureboot_raw(&self) -> Option<u8> {
        let p = self
            .root
            .join("firmware/efi/efivars")
            .join(Self::SECUREBOOT_VAR);
        let data = std::fs::read(&p).ok()?;
        // Skip the 4-byte EFI attributes header.
        data.get(4).copied()
    }

    /// Whether the fwupd LVFS metadata store exists (daemon installed).
    pub fn fwupd_present(&self) -> bool {
        Path::new("/var/lib/fwupd").is_dir()
    }

    /// True when an ARM/RISC-V device-tree is present in sysfs.
    ///
    /// Returns `true` when `/sys/firmware/devicetree/base/` (or the
    /// overridden root equivalent) is a directory.
    pub fn has_device_tree(&self) -> bool {
        self.root.join("firmware/devicetree/base").is_dir()
    }

    /// Board model string from the DT root `model` property.
    ///
    /// Returns the text from `<sysfs>/firmware/devicetree/base/model`
    /// (NUL-terminated in DT; we strip the NUL).  Returns `None` when
    /// the board has no device-tree or the `model` property is absent.
    ///
    /// Example: `"Raspberry Pi 4 Model B Rev 1.4"`.
    pub fn dt_board_model(&self) -> Option<String> {
        let p = self.root.join("firmware/devicetree/base/model");
        std::fs::read(&p).ok().and_then(|bytes| {
            // DT strings are NUL-terminated; strip trailing NUL and whitespace.
            let s = bytes
                .split(|&b| b == 0)
                .next()
                .map(|b| String::from_utf8_lossy(b).trim().to_string())
                .filter(|s| !s.is_empty());
            s
        })
    }

    /// Root compatible strings from `<sysfs>/firmware/devicetree/base/compatible`.
    ///
    /// The DT root `compatible` property lists the board's compatible strings in
    /// most-specific → least-specific order, NUL-separated.
    /// Returns an empty `Vec` when DT is absent or the file is unreadable.
    ///
    /// Example: `["raspberrypi,4-model-b", "brcm,bcm2711"]`.
    pub fn dt_compatible(&self) -> Vec<String> {
        let p = self.root.join("firmware/devicetree/base/compatible");
        std::fs::read(&p)
            .ok()
            .map(|bytes| {
                bytes
                    .split(|&b| b == 0)
                    .map(|s| String::from_utf8_lossy(s).trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Summarise the firmware environment as a human-readable string.
    ///
    /// Combines UEFI/BIOS detection, SecureBoot, DT board model, and
    /// microcode version into a single line suitable for log output.
    pub fn firmware_summary(&self) -> String {
        let fw_type = if self.is_uefi() { "UEFI" } else { "BIOS" };
        let sb = match self.secureboot_state() {
            SecureBootState::Enabled => "SecureBoot=on",
            SecureBootState::Disabled => "SecureBoot=off",
            _ => "SecureBoot=unknown",
        };
        let dt_part = if self.has_device_tree() {
            let model = self.dt_board_model().unwrap_or_else(|| "unknown".into());
            format!(" DT-board=\"{model}\"")
        } else {
            String::new()
        };
        let uc = match self.microcode_version() {
            Some(v) => format!(" microcode={v}"),
            None => String::new(),
        };
        format!("firmware={fw_type} {sb}{dt_part}{uc}")
    }
}

impl Default for Sysfs {
    fn default() -> Self {
        Self::new()
    }
}

/// A curated database of well-known ARM/RISC-V SBC compatible strings.
///
/// Maps DT root `compatible` strings (first/most-specific entry) to a
/// human-readable board name.  Used by the installer to identify the
/// target board without requiring external hardware databases.
///
/// The table covers RPi 4/5, common Rockchip RK3588/RK3399 boards,
/// and a selection of other popular SBCs.
static KNOWN_BOARDS: &[(&str, &str)] = &[
    // Raspberry Pi
    ("raspberrypi,5-model-b", "Raspberry Pi 5 Model B"),
    ("raspberrypi,4-model-b", "Raspberry Pi 4 Model B"),
    ("raspberrypi,400", "Raspberry Pi 400"),
    ("raspberrypi,4-compute-module", "Raspberry Pi CM4"),
    ("raspberrypi,3-model-b-plus", "Raspberry Pi 3 Model B+"),
    ("raspberrypi,3-model-b", "Raspberry Pi 3 Model B"),
    ("raspberrypi,2-model-b", "Raspberry Pi 2 Model B"),
    ("raspberrypi,model-b-plus", "Raspberry Pi 1 Model B+"),
    ("raspberrypi,model-zero-2-w", "Raspberry Pi Zero 2 W"),
    // Rockchip RK3588
    ("radxa,rock-5b", "Radxa ROCK 5B (RK3588)"),
    ("radxa,rock-5b-plus", "Radxa ROCK 5B+ (RK3588S)"),
    ("radxa,rock-5a", "Radxa ROCK 5A (RK3588S)"),
    ("radxa,rock-5c", "Radxa ROCK 5C (RK3588S2)"),
    ("friendlyarm,nanopc-t6", "FriendlyElec NanoPC-T6 (RK3588)"),
    ("khadas,edge2", "Khadas Edge2 (RK3588S)"),
    ("orange-pi,5", "Orange Pi 5 (RK3588S)"),
    ("orange-pi,5-plus", "Orange Pi 5 Plus (RK3588)"),
    // Rockchip RK3399
    ("pine64,rockpro64-v2.0", "PINE64 ROCKPro64 (RK3399)"),
    ("vamrs,rock960", "Vamrs ROCK960 (RK3399)"),
    ("firefly,rk3399-firefly", "Firefly-RK3399"),
    // Allwinner
    ("pine64,pine-a64-plus", "PINE64 (Allwinner A64)"),
    ("pine64,pine-h64-model-b", "PINE H64 Model B (Allwinner H6)"),
    ("pine64,sopine-baseboard", "PINE64 SOPine (Allwinner A64)"),
    // Amlogic
    ("amlogic,s905x3", "Amlogic S905X3 SBC"),
    ("khadas,vim3", "Khadas VIM3 (Amlogic A311D)"),
    ("khadas,vim3l", "Khadas VIM3L (Amlogic S905D3)"),
    ("amlogic,a311d", "Amlogic A311D SBC"),
    // Qualcomm
    (
        "qcom,sc8280xp-lenovo-thinkpad-x13s",
        "Lenovo ThinkPad X13s (Qualcomm SC8280XP)",
    ),
    // RISC-V
    ("starfive,visionfive-v2", "StarFive VisionFive 2 (JH7110)"),
    ("sipeed,lichee-rv", "Sipeed LicheeRV (Allwinner D1)"),
];

/// Look up a board name from a slice of DT root `compatible` strings.
///
/// Tries each entry in `compatible` against the known-board database
/// (most-specific first) and returns the first match.  Returns `None`
/// when no match is found.
pub fn known_board_from_compatible(compatible: &[String]) -> Option<&'static str> {
    for compat in compatible {
        for (key, name) in KNOWN_BOARDS {
            if compat.trim() == *key {
                return Some(name);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_sysfs(tag: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("sigmaos-sysfs-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("firmware/efi/efivars")).unwrap();
        std::fs::create_dir_all(root.join("class/dmi/id")).unwrap();
        std::fs::create_dir_all(root.join("devices/system/cpu/cpu0/microcode")).unwrap();
        root
    }

    #[test]
    fn test_uefi_and_dmi() {
        let root = fake_sysfs("a");
        std::fs::write(
            root.join("class/dmi/id/bios_vendor"),
            "American Megatrends\n",
        )
        .unwrap();
        std::fs::write(root.join("class/dmi/id/bios_version"), "3402\n").unwrap();
        std::fs::write(root.join("class/dmi/id/bios_date"), "03/14/2024\n").unwrap();
        std::fs::write(
            root.join("devices/system/cpu/cpu0/microcode/version"),
            "0x8001234\n",
        )
        .unwrap();
        let s = Sysfs::with_root(&root);
        assert!(s.is_uefi());
        let info = s.bios_info();
        assert_eq!(info.vendor, "American Megatrends");
        assert_eq!(info.version, "3402");
        assert_eq!(s.microcode_version().as_deref(), Some("0x8001234"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_secureboot_var() {
        let root = fake_sysfs("b");
        let var = root.join("firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c");
        // attributes(4) + value
        std::fs::write(&var, [0u8, 0, 0, 0, 1u8]).unwrap();
        let s = Sysfs::with_root(&root);
        assert_eq!(s.secureboot_state(), SecureBootState::Enabled);
        assert_eq!(s.secureboot_raw(), Some(1));
        std::fs::write(&var, [0u8, 0, 0, 0, 0u8]).unwrap();
        assert_eq!(s.secureboot_state(), SecureBootState::Disabled);
        // Missing var → Disabled (not enforcing).
        let root2 = fake_sysfs("c");
        assert_eq!(
            Sysfs::with_root(&root2).secureboot_state(),
            SecureBootState::Disabled
        );
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&root2);
    }

    #[test]
    fn test_efivars_listed() {
        let root = fake_sysfs("d");
        std::fs::write(
            root.join("firmware/efi/efivars/BootOrder-8be4df61-93ca-11d2-aa0d-00e098032b8c"),
            b"x",
        )
        .unwrap();
        std::fs::write(
            root.join("firmware/efi/efivars/Timeout-8be4df61-93ca-11d2-aa0d-00e098032b8c"),
            b"x",
        )
        .unwrap();
        let names = Sysfs::with_root(&root).efivars();
        assert_eq!(names.len(), 2);
        assert!(names[0].starts_with("BootOrder"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_dt_board_model_aaa() {
        // Arrange: fake DT tree with model property
        let root = fake_sysfs("e");
        let dt_base = root.join("firmware/devicetree/base");
        std::fs::create_dir_all(&dt_base).unwrap();
        // DT strings are NUL-terminated
        std::fs::write(dt_base.join("model"), b"Raspberry Pi 4 Model B Rev 1.4\0").unwrap();
        // Act
        let s = Sysfs::with_root(&root);
        let model = s.dt_board_model().unwrap();
        // Assert
        assert_eq!(model, "Raspberry Pi 4 Model B Rev 1.4");
        assert!(s.has_device_tree());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_dt_compatible_aaa() {
        // Arrange: root compatible property with two strings
        let root = fake_sysfs("f");
        let dt_base = root.join("firmware/devicetree/base");
        std::fs::create_dir_all(&dt_base).unwrap();
        std::fs::write(
            dt_base.join("compatible"),
            b"raspberrypi,4-model-b\0brcm,bcm2711\0",
        )
        .unwrap();
        // Act
        let s = Sysfs::with_root(&root);
        let compat = s.dt_compatible();
        // Assert
        assert_eq!(compat, vec!["raspberrypi,4-model-b", "brcm,bcm2711"]);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_no_dt_returns_none_and_empty_aaa() {
        // Arrange: no DT dir (x86 system)
        let root = fake_sysfs("g");
        let s = Sysfs::with_root(&root);
        // Assert
        assert!(!s.has_device_tree());
        assert!(s.dt_board_model().is_none());
        assert!(s.dt_compatible().is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_firmware_summary_uefi_no_dt_aaa() {
        // Arrange: UEFI system without DT
        let root = fake_sysfs("h");
        let s = Sysfs::with_root(&root);
        let summary = s.firmware_summary();
        assert!(summary.contains("firmware=UEFI"));
        assert!(summary.contains("SecureBoot="));
        assert!(!summary.contains("DT-board"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_firmware_summary_dt_board_aaa() {
        // Arrange: ARM board with DT
        let root = std::env::temp_dir().join(format!("sigmaos-sysfs-i-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        // No EFI dir → BIOS
        let dt_base = root.join("firmware/devicetree/base");
        std::fs::create_dir_all(&dt_base).unwrap();
        std::fs::write(dt_base.join("model"), b"Orange Pi 5\0").unwrap();
        let s = Sysfs::with_root(&root);
        let summary = s.firmware_summary();
        assert!(summary.contains("firmware=BIOS"));
        assert!(summary.contains("DT-board=\"Orange Pi 5\""));
        let _ = std::fs::remove_dir_all(&root);
    }

    // ── known_board_from_compatible ───────────────────────────────────────

    #[test]
    fn known_board_rpi5_exact_match_aaa() {
        // Arrange
        let compat = vec![
            "raspberrypi,5-model-b".to_string(),
            "brcm,bcm2712".to_string(),
        ];
        // Act
        let name = known_board_from_compatible(&compat);
        // Assert
        assert_eq!(name, Some("Raspberry Pi 5 Model B"));
    }

    #[test]
    fn known_board_rk3588_radxa_match_aaa() {
        // Arrange: RK3588 board (Radxa ROCK 5B)
        let compat = vec!["radxa,rock-5b".to_string(), "rockchip,rk3588".to_string()];
        // Act
        let name = known_board_from_compatible(&compat);
        // Assert
        assert_eq!(name, Some("Radxa ROCK 5B (RK3588)"));
    }

    #[test]
    fn known_board_no_match_returns_none_aaa() {
        // Arrange: unknown board
        let compat = vec!["unknown,board-x1".to_string(), "some,soc".to_string()];
        // Act
        let name = known_board_from_compatible(&compat);
        // Assert
        assert_eq!(name, None);
    }

    #[test]
    fn known_board_fallback_to_second_entry_aaa() {
        // Arrange: first entry unknown, second matches
        let compat = vec![
            "unknown,custom-variant".to_string(),
            "raspberrypi,4-model-b".to_string(),
            "brcm,bcm2711".to_string(),
        ];
        // Act
        let name = known_board_from_compatible(&compat);
        // Assert: falls back to second entry
        assert_eq!(name, Some("Raspberry Pi 4 Model B"));
    }

    #[test]
    fn known_board_empty_slice_returns_none_aaa() {
        // Arrange
        let compat: Vec<String> = vec![];
        // Act
        let name = known_board_from_compatible(&compat);
        // Assert
        assert_eq!(name, None);
    }
}
