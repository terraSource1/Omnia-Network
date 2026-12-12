// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Inventory parsers on sample output of each OS, plus one real collection on this machine.

use super::*;

#[test]
fn linux_dmi_and_raspberry_pi_device_tree() {
    let laptop = linux_ids([Some("LENOVO\n"), Some("20XWCTO1WW\n"), None], None, None);
    assert_eq!(laptop, Ids { manufacturer: "LENOVO".into(), model: "20XWCTO1WW".into(), serial: String::new() });
    let board = linux_ids([Some("To Be Filled By O.E.M.\n"), Some("Default string\n"), Some("Default string\n")], None, None);
    assert_eq!(board, Ids::default());
    // /proc/device-tree strings end with NUL
    let pi = linux_ids([None, None, None], Some("Raspberry Pi 4 Model B Rev 1.4\0"), Some("10000000a1b2c3d4\0"));
    assert_eq!(pi, Ids { manufacturer: "Raspberry Pi Ltd".into(), model: "Raspberry Pi 4 Model B Rev 1.4".into(), serial: "10000000a1b2c3d4".into() });
    assert_eq!(clean_hw("  0000000000  "), "");
    assert_eq!(clean_hw(&"x".repeat(300)).len(), 200);
}

const SP_HARDWARE: &str = r#"{
  "SPHardwareDataType" : [
    {
      "_name" : "hardware_overview",
      "activation_lock_status" : "activation_lock_disabled",
      "boot_rom_version" : "10151.41.12",
      "chip_type" : "Apple M1 Pro",
      "machine_model" : "MacBookPro18,3",
      "machine_name" : "MacBook Pro",
      "model_number" : "Z15G000CKD/A",
      "number_processors" : "proc 8:6:2",
      "os_loader_version" : "10151.41.12",
      "physical_memory" : "16 GB",
      "platform_UUID" : "00000000-0000-0000-0000-000000000000",
      "provisioning_UDID" : "00000000-000000000000001E",
      "serial_number" : "C02XK1ABCDEF"
    }
  ]
}"#;

#[test]
fn macos_system_profiler() {
    let ids = parse_system_profiler_hw(SP_HARDWARE);
    assert_eq!(ids, Ids { manufacturer: "Apple".into(), model: "MacBook Pro (MacBookPro18,3)".into(), serial: "C02XK1ABCDEF".into() });
    assert_eq!(parse_system_profiler_hw("not json"), Ids::default());
}

const REG_BIOS: &str = "\r\nHKEY_LOCAL_MACHINE\\HARDWARE\\DESCRIPTION\\System\\BIOS\r\n    BiosMajorRelease    REG_DWORD    0x1\r\n    BIOSVendor    REG_SZ    Dell Inc.\r\n    BIOSVersion    REG_SZ    1.21.0\r\n    BaseBoardManufacturer    REG_SZ    Dell Inc.\r\n    SystemFamily    REG_SZ    Latitude\r\n    SystemManufacturer    REG_SZ    Dell Inc.\r\n    SystemProductName    REG_SZ    Latitude 7420\r\n    SystemSKU    REG_SZ    0A8C\r\n    SystemVersion    REG_SZ    \r\n\r\n";

#[test]
fn windows_reg_query() {
    assert_eq!(parse_reg_value(REG_BIOS, "SystemManufacturer").as_deref(), Some("Dell Inc."));
    assert_eq!(parse_reg_value(REG_BIOS, "SystemProductName").as_deref(), Some("Latitude 7420"));
    assert_eq!(parse_reg_value(REG_BIOS, "SystemVersion").as_deref(), Some(""));
    assert_eq!(parse_reg_value(REG_BIOS, "BiosMajorRelease"), None);
    assert_eq!(parse_reg_value("ERROR: The system was unable to find the specified registry key or value.", "SystemManufacturer"), None);
}

#[test]
fn linux_dmi_bios_and_board() {
    let fw = linux_firmware([Some("LENOVO\n"), Some("R0ZET58W (1.36 )\n"), Some("02/22/2024\n"), Some("LENOVO\n"), Some("20Q700ANGE\n")]);
    assert_eq!(
        fw,
        Firmware {
            bios_vendor: "LENOVO".into(),
            bios_version: "R0ZET58W (1.36 )".into(),
            bios_date: "02/22/2024".into(),
            board_vendor: "LENOVO".into(),
            board_model: "20Q700ANGE".into(),
        }
    );
    // unreadable files and firmware placeholders are empty
    let board = linux_firmware([Some("American Megatrends Inc.\n"), None, Some("\n"), Some("To Be Filled By O.E.M.\n"), Some("Default string\n")]);
    assert_eq!(board, Firmware { bios_vendor: "American Megatrends Inc.".into(), ..Firmware::default() });
    assert_eq!(linux_firmware([None; 5]), Firmware::default());
}

const REG_BIOS_FULL: &str = "\r\nHKEY_LOCAL_MACHINE\\HARDWARE\\DESCRIPTION\\System\\BIOS\r\n    BaseBoardManufacturer    REG_SZ    ASUSTeK COMPUTER INC.\r\n    BaseBoardProduct    REG_SZ    PRIME B450M-A\r\n    BaseBoardVersion    REG_SZ    Rev X.0x\r\n    BiosMajorRelease    REG_DWORD    0x5\r\n    BIOSReleaseDate    REG_SZ    10/14/2022\r\n    BIOSVendor    REG_SZ    American Megatrends Inc.\r\n    BIOSVersion    REG_SZ    4602\r\n    SystemManufacturer    REG_SZ    System manufacturer\r\n    SystemProductName    REG_SZ    System Product Name\r\n\r\n";

#[test]
fn windows_registry_bios_and_board() {
    let fw = windows_firmware(REG_BIOS_FULL);
    assert_eq!(
        fw,
        Firmware {
            bios_vendor: "American Megatrends Inc.".into(),
            bios_version: "4602".into(),
            bios_date: "10/14/2022".into(),
            board_vendor: "ASUSTeK COMPUTER INC.".into(),
            board_model: "PRIME B450M-A".into(),
        }
    );
    // `BIOSVersion` is not mistaken for `BiosMajorRelease`, missing values are empty
    let dell = windows_firmware(REG_BIOS);
    assert_eq!((dell.bios_vendor.as_str(), dell.bios_version.as_str(), dell.board_vendor.as_str()), ("Dell Inc.", "1.21.0", "Dell Inc."));
    assert_eq!((dell.bios_date.as_str(), dell.board_model.as_str()), ("", ""));
    assert_eq!(windows_firmware("ERROR: The system was unable to find the specified registry key or value."), Firmware::default());
}

#[test]
fn old_and_new_hardware_json_are_both_accepted() {
    // an inventory of an agent before session 15: no BIOS or board fields
    let old = r#"{"manufacturer":"Dell Inc.","model":"Latitude 7420","serial":"","cpu_model":"Intel(R) Core(TM) i5-1145G7","cpu_cores":4,"ram_mb":16000,"disks":[],"macs":[]}"#;
    let hw: Hardware = serde_json::from_str(old).unwrap();
    assert_eq!((hw.model.as_str(), hw.bios_version.as_str(), hw.board_model.as_str()), ("Latitude 7420", "", ""));
    let new = serde_json::to_value(Hardware { bios_version: "1.21.0".into(), board_model: "0VJ1KM".into(), ..hw }).unwrap();
    assert_eq!((new["bios_version"].as_str(), new["board_model"].as_str()), (Some("1.21.0"), Some("0VJ1KM")));
    for key in ["bios_vendor", "bios_date", "board_vendor"] {
        assert_eq!(new[key], "", "{key}");
    }
    let back: Hardware = serde_json::from_value(new).unwrap();
    assert_eq!(back.bios_version, "1.21.0");
}

#[test]
fn os_release_arch_and_target() {
    let text = "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nNAME=\"Debian GNU/Linux\"\nVERSION_ID=\"12\"\nID=debian\n";
    assert_eq!(parse_os_release(text), (Some("Debian GNU/Linux 12 (bookworm)".into()), Some("12".into())));
    assert_eq!(parse_os_release(""), (None, None));
    assert_eq!(arch_name("arm"), "armv7");
    assert_eq!(arch_name("aarch64"), "aarch64");
    assert_eq!(target_triple("x86_64", "windows", ""), "x86_64-pc-windows-msvc");
    assert_eq!(target_triple("aarch64", "macos", ""), "aarch64-apple-darwin");
    assert_eq!(target_triple("arm", "linux", "gnu"), "armv7-unknown-linux-gnueabihf");
    assert_eq!(target_triple("x86_64", "linux", "musl"), "x86_64-unknown-linux-musl");
}

#[test]
fn disks_and_macs_are_filtered() {
    assert!(keep_disk("ext4", "/", 100));
    assert!(keep_disk("NTFS", "C:\\", 100));
    assert!(keep_disk("apfs", "/", 100));
    assert!(!keep_disk("apfs", "/System/Volumes/Data", 100));
    assert!(!keep_disk("squashfs", "/snap/core22/1380", 100));
    assert!(!keep_disk("tmpfs", "/dev/shm", 100));
    assert!(!keep_disk("ext4", "/", 0));
}

#[test]
fn bind_mounts_of_the_root_device_are_not_disks() {
    // vps-example: the agent's systemd sandbox folders showed as three more 95.8 GB disks
    let items: Vec<(String, String)> = [
        ("/dev/sda1", "/etc/omnia-agent"),
        ("/dev/sda1", "/"),
        ("/dev/sda1", "/var/lib/omnia-agent"),
        ("/dev/sda1", "/var/tmp"),
        ("/dev/sdb1", "/data"),
        ("/dev/sda15", "/boot/efi"),
    ]
    .iter()
    .map(|(d, m)| (d.to_string(), m.to_string()))
    .collect();
    let kept: Vec<&str> = distinct_disks(&items).into_iter().map(|i| items[i].1.as_str()).collect();
    assert_eq!(kept, ["/", "/data", "/boot/efi"]);
    // Windows: names are labels, often equal; every drive letter stays
    let windows: Vec<(String, String)> = [("Local Disk", "C:\\"), ("Local Disk", "D:\\")].iter().map(|(d, m)| (d.to_string(), m.to_string())).collect();
    assert_eq!(distinct_disks(&windows), [0, 1]);
    let ifs = [
        ("eth0", "DC:A6:32:01:02:03"),
        ("wlan0", "dc:a6:32:01:02:04"),
        ("docker0", "02:42:ac:11:00:01"),
        ("veth1a2b", "aa:bb:cc:00:00:01"),
        ("lo", "00:00:00:00:00:00"),
        ("en0", "dc:a6:32:01:02:03"),
    ];
    let list: Vec<(String, String)> = ifs.iter().map(|(a, b)| ((*a).to_string(), (*b).to_string())).collect();
    assert_eq!(select_macs(&list), vec!["dc:a6:32:01:02:03", "dc:a6:32:01:02:04"]);
    assert_eq!(gb(1_073_741_824 * 476 + 966_367_641), 476.9);
}

#[test]
fn a_real_inventory_of_this_machine_fits_the_contract() {
    let inv = collect(7.0);
    assert_eq!(inv.os.family, std::env::consts::OS);
    assert!(!inv.os.kernel.is_empty());
    assert!(inv.hardware.ram_mb > 0 && inv.hardware.cpu_cores > 0);
    assert!(inv.hardware.disks.len() <= crate::protocol::MAX_DISKS && inv.hardware.macs.len() <= MAX_MACS);
    assert_eq!(inv.agent.version, crate::AGENT_VERSION);
    let json = serde_json::to_value(&inv).unwrap();
    for key in ["os", "hardware", "agent", "collected_at"] {
        assert!(json.get(key).is_some(), "{key}");
    }
}

#[test]
fn windows_server_reports_its_release_not_a_desktop_number() {
    let keys = |product: &str, edition: &str, installation: &str, display: &str, release: &str, build: &str| WindowsVersionKeys {
        product_name: product.into(),
        edition_id: edition.into(),
        installation_type: installation.into(),
        display_version: display.into(),
        release_id: release.into(),
        build: build.into(),
    };
    // the Windows Server 2025 VM of the test: sysinfo said "11 (26100)"
    let server_2025 = keys("Windows Server 2025 Standard Evaluation", "ServerStandardEval", "Server", "24H2", "2009", "26100");
    assert_eq!(windows_server_version(&server_2025).as_deref(), Some("24H2 (26100)"));
    // Server Core, found by the installation type alone
    let core = keys("", "", "Server Core", "21H2", "", "20348");
    assert_eq!(windows_server_version(&core).as_deref(), Some("21H2 (20348)"));
    // 2016/2019 have no DisplayVersion yet: the ReleaseId
    let server_2019 = keys("Windows Server 2019 Datacenter", "ServerDatacenter", "Server", "", "1809", "17763");
    assert_eq!(windows_server_version(&server_2019).as_deref(), Some("1809 (17763)"));
    assert_eq!(windows_server_version(&keys("Windows Server 2016", "", "", "", "", "14393")).as_deref(), Some("14393"));
    assert_eq!(windows_server_version(&keys("Windows Server 2016", "", "", "", "", "")), None);
    // desktops keep sysinfo's "11 (26100)" / "10 (19045)"
    assert_eq!(windows_server_version(&keys("Windows 10 Pro", "Professional", "Client", "24H2", "2009", "26100")), None);
    assert_eq!(windows_server_version(&keys("Windows 10 Home", "Core", "Client", "22H2", "2009", "19045")), None);
    assert_eq!(windows_server_version(&WindowsVersionKeys::default()), None);
}
