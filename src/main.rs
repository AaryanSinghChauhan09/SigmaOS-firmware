// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]
//! `sigmaos-firmware` — firmware detection and reporting CLI.
//!
//! USAGE:
//!   sigmaos-firmware [--json] <COMMAND>
//!
//! COMMANDS:
//!   detect          Report firmware type (UEFI/BIOS), SecureBoot, TPM presence, microcode
//!   secureboot      Print SecureBoot state only
//!   efivars         List EFI variable names
//!
//! EXIT CODES:
//!   0  success
//!   1  runtime error
//!   2  usage error

use sigmaos_firmware::{known_board_from_compatible, SecureBootState, Sysfs};
use std::process::ExitCode;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn print_usage() {
    println!(
        "sigmaos-firmware {VERSION}\n\
         \n\
         USAGE: sigmaos-firmware [--json] <COMMAND>\n\
         \n\
         COMMANDS:\n\
         \tdetect      Report firmware type (UEFI/BIOS), SecureBoot state, microcode version\n\
         \tsecureboot  Print SecureBoot state only\n\
         \tefivars     List EFI variable names\n\
         \tdt          Report ARM device-tree board model and compatible strings\n\
         \tsummary     One-line firmware environment summary\n\
         \n\
         OPTIONS:\n\
         \t--json      Emit JSON output\n\
         \t-h, --help  Print this help and exit 0\n\
         \t-V, --version  Print version and exit 0"
    );
}

fn json_str(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

fn cmd_detect(json: bool) -> ExitCode {
    let sys = Sysfs::new();
    let is_uefi = sys.is_uefi();
    let firmware_type = if is_uefi { "UEFI" } else { "BIOS/Legacy" };
    let sb = sys.secureboot_state();
    let sb_str = match sb {
        SecureBootState::Enabled => "Enabled",
        SecureBootState::Disabled => "Disabled",
        SecureBootState::AuditMode => "AuditMode",
    };
    let bios = sys.bios_info();
    let microcode = sys.microcode_version().unwrap_or_default();
    let fwupd = sys.fwupd_present();

    if json {
        println!(
            "{{\"firmware_type\":\"{}\",\"secureboot\":\"{}\",\
             \"bios_vendor\":\"{}\",\"bios_version\":\"{}\",\
             \"bios_date\":\"{}\",\"board\":\"{}\",\
             \"microcode_version\":\"{}\",\"fwupd_present\":{}}}",
            json_str(firmware_type),
            json_str(sb_str),
            json_str(&bios.vendor),
            json_str(&bios.version),
            json_str(&bios.date),
            json_str(&bios.release),
            json_str(&microcode),
            fwupd,
        );
    } else {
        println!("Firmware type  : {firmware_type}");
        println!("Secure Boot    : {sb_str}");
        println!("BIOS vendor    : {}", bios.vendor);
        println!("BIOS version   : {}", bios.version);
        println!("BIOS date      : {}", bios.date);
        println!("Board          : {}", bios.release);
        println!("Microcode ver  : {microcode}");
        println!("fwupd present  : {fwupd}");
    }
    ExitCode::SUCCESS
}

fn cmd_secureboot(json: bool) -> ExitCode {
    let sys = Sysfs::new();
    let sb = sys.secureboot_state();
    let sb_str = match sb {
        SecureBootState::Enabled => "Enabled",
        SecureBootState::Disabled => "Disabled",
        SecureBootState::AuditMode => "AuditMode",
    };
    if json {
        println!("{{\"secureboot\":\"{sb_str}\"}}");
    } else {
        println!("{sb_str}");
    }
    ExitCode::SUCCESS
}

fn cmd_efivars(json: bool) -> ExitCode {
    let sys = Sysfs::new();
    let vars = sys.efivars();
    if vars.is_empty() {
        if json {
            println!("{{\"efivars\":[]}}");
        } else {
            println!("(no efivars — system may be BIOS or efivars not mounted)");
        }
        return ExitCode::SUCCESS;
    }
    if json {
        let entries: Vec<String> = vars
            .iter()
            .map(|v| format!("\"{}\"", json_str(v)))
            .collect();
        println!("{{\"efivars\":[{}]}}", entries.join(","));
    } else {
        for v in &vars {
            println!("{v}");
        }
    }
    ExitCode::SUCCESS
}

fn cmd_dt(json: bool) -> ExitCode {
    let sys = Sysfs::new();
    if !sys.has_device_tree() {
        if json {
            println!("{{\"device_tree\":false}}");
        } else {
            println!("Device-tree not present (non-ARM system or DT not accessible)");
        }
        return ExitCode::SUCCESS;
    }
    let model = sys.dt_board_model().unwrap_or_default();
    let compat = sys.dt_compatible();
    let known_board = known_board_from_compatible(&compat);
    if json {
        let compat_json: Vec<String> = compat
            .iter()
            .map(|c| format!("\"{}\"", json_str(c)))
            .collect();
        let kb_json = known_board
            .map(|n| format!("\"{}\"", json_str(n)))
            .unwrap_or_else(|| "null".to_string());
        println!(
            "{{\"device_tree\":true,\"board_model\":\"{}\",\"known_board\":{},\"compatible\":[{}]}}",
            json_str(&model),
            kb_json,
            compat_json.join(",")
        );
    } else {
        println!("Device-tree board detected");
        println!("Model      : {model}");
        if let Some(board) = known_board {
            println!("Known board: {board}");
        }
        if !compat.is_empty() {
            println!("Compatible :");
            for c in &compat {
                println!("  {c}");
            }
        }
    }
    ExitCode::SUCCESS
}

fn cmd_summary(json: bool) -> ExitCode {
    let sys = Sysfs::new();
    let line = sys.firmware_summary();
    if json {
        println!("{{\"summary\":\"{}\"}}", json_str(&line));
    } else {
        println!("{line}");
    }
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();

    // Pre-scan for help/version before command dispatch.
    for a in &args {
        match a.as_str() {
            "-h" | "--help" => {
                print_usage();
                return ExitCode::SUCCESS;
            }
            "-V" | "--version" => {
                println!("sigmaos-firmware {VERSION}");
                return ExitCode::SUCCESS;
            }
            _ => {}
        }
    }

    let mut json = false;
    let mut positional: Vec<&str> = Vec::new();
    for a in &args {
        match a.as_str() {
            "--json" => json = true,
            other => positional.push(other),
        }
    }

    let cmd = match positional.first().copied() {
        Some(c) => c,
        None => {
            eprintln!(
                "usage: sigmaos-firmware [--json] <detect|secureboot|efivars>\n\
                 Run `sigmaos-firmware --help` for details."
            );
            return ExitCode::from(2);
        }
    };

    match cmd {
        "detect" => cmd_detect(json),
        "secureboot" => cmd_secureboot(json),
        "efivars" => cmd_efivars(json),
        "dt" => cmd_dt(json),
        "summary" => cmd_summary(json),
        unknown => {
            eprintln!(
                "sigmaos-firmware: unknown command '{unknown}'\n\
                 Run `sigmaos-firmware --help` for usage."
            );
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use sigmaos_firmware::Sysfs;
    use std::path::PathBuf;

    fn fake_uefi_root(tag: &str) -> PathBuf {
        let root =
            std::env::temp_dir().join(format!("sigmaos-fw-main-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("firmware/efi/efivars")).unwrap();
        std::fs::create_dir_all(root.join("class/dmi/id")).unwrap();
        root
    }

    fn fake_bios_root(tag: &str) -> PathBuf {
        let root =
            std::env::temp_dir().join(format!("sigmaos-fw-bios-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("class/dmi/id")).unwrap();
        root
    }

    #[test]
    fn test_detect_uefi_is_true_aaa() {
        // Arrange
        let root = fake_uefi_root("a");
        // Act
        let sys = Sysfs::with_root(&root);
        // Assert
        assert!(sys.is_uefi(), "UEFI root should report UEFI");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_detect_bios_is_false_aaa() {
        // Arrange
        let root = fake_bios_root("b");
        // Act
        let sys = Sysfs::with_root(&root);
        // Assert
        assert!(!sys.is_uefi(), "BIOS root should not report UEFI");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_efivars_empty_on_bios_aaa() {
        let root = fake_bios_root("c");
        let sys = Sysfs::with_root(&root);
        assert!(sys.efivars().is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_bios_info_defaults_empty_aaa() {
        let root = fake_bios_root("d");
        let sys = Sysfs::with_root(&root);
        let info = sys.bios_info();
        assert_eq!(info.vendor, "");
        assert_eq!(info.version, "");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_bios_info_reads_dmi_aaa() {
        // Arrange
        let root = fake_uefi_root("e");
        std::fs::write(root.join("class/dmi/id/bios_vendor"), "AMI\n").unwrap();
        std::fs::write(root.join("class/dmi/id/bios_version"), "F.40\n").unwrap();
        std::fs::write(root.join("class/dmi/id/bios_date"), "01/15/2025\n").unwrap();
        // Act
        let sys = Sysfs::with_root(&root);
        let info = sys.bios_info();
        // Assert
        assert_eq!(info.vendor, "AMI");
        assert_eq!(info.version, "F.40");
        assert_eq!(info.date, "01/15/2025");
        let _ = std::fs::remove_dir_all(&root);
    }
}
