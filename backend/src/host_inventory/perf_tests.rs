// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! The performance parser on recorded outputs (`tests/fixtures/ssh_perf/`: Debian 12 read twice
//! five minutes apart, Alpine 3.20 with BusyBox `df`, an old kernel without `MemAvailable`) and on
//! hostile input.

use super::*;

macro_rules! fixture {
    ($name:literal) => {
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/ssh_perf/", $name))
    };
}

fn value(samples: &[(String, f64)], metric: &str) -> Option<f64> {
    samples.iter().find(|(m, _)| m == metric).map(|(_, v)| *v)
}

#[test]
fn a_first_reading_gives_the_instant_values_only() {
    let r = parse(fixture!("debian12_first.txt"));
    assert_eq!(r.load, Some([0.42, 0.36, 0.30]));
    assert_eq!(r.uptime, Some(86400.5));
    assert_eq!(r.mem_percent, Some(25.0));
    // lo, docker0 and the veth are not counted; loop, partitions and dm-0 are not whole disks
    assert_eq!(r.net, Some(ByteCounters { a: 1_000_000_000, b: 500_000_000 }));
    assert_eq!(r.disk_io, Some(ByteCounters { a: 24_390_294 * 512, b: 33_927_098 * 512 }));
    // udev, tmpfs, the snap loop and the docker overlay are not partitions; a mount with a space stays whole
    let mounts: Vec<(&str, f64)> = r.mounts.iter().map(|m| (m.mount.as_str(), m.percent)).collect();
    assert_eq!(mounts, vec![("/", 41.0), ("/boot/efi", 1.2), ("/var/lib/backup data", 94.0)]);

    let s = samples(None, &r);
    assert_eq!(value(&s, "load.1"), Some(0.42));
    assert_eq!(value(&s, "load.15"), Some(0.30));
    assert_eq!(value(&s, "mem.percent"), Some(25.0));
    assert_eq!(value(&s, "uptime.seconds"), Some(86400.0));
    assert_eq!(value(&s, "disk.percent"), Some(94.0), "the fullest partition");
    assert_eq!(value(&s, "disk./.percent"), Some(41.0));
    assert_eq!(value(&s, "disk./var/lib/backup data.percent"), Some(94.0));
    for counter in ["cpu.percent", "net.rx_bps", "net.tx_bps", "disk.read_bps", "disk.write_bps"] {
        assert_eq!(value(&s, counter), None, "{counter}: never from one reading");
    }
}

#[test]
fn two_readings_of_the_same_boot_give_the_rates() {
    let first = parse(fixture!("debian12_first.txt"));
    let second = parse(fixture!("debian12_second.txt"));
    let s = samples(Some(&first), &second);
    // 10000 busy ticks out of 31000 over the 300 s between the readings
    assert_eq!(value(&s, "cpu.percent"), Some(32.3));
    assert_eq!(value(&s, "mem.percent"), Some(50.0));
    assert_eq!(value(&s, "net.rx_bps"), Some(100_000.0));
    assert_eq!(value(&s, "net.tx_bps"), Some(20_000.0));
    assert_eq!(value(&s, "disk.read_bps"), Some(1_000_107.0));
    assert_eq!(value(&s, "disk.write_bps"), Some(2_000_213.0));
    assert_eq!(value(&s, "load.1"), Some(1.2));
}

#[test]
fn a_reboot_or_a_long_gap_gives_no_rates() {
    let first = parse(fixture!("debian12_first.txt"));
    let mut rebooted = parse(fixture!("debian12_second.txt"));
    rebooted.uptime = Some(120.0);
    assert_eq!(value(&samples(Some(&first), &rebooted), "cpu.percent"), None);
    let mut later = parse(fixture!("debian12_second.txt"));
    later.uptime = Some(86400.5 + MAX_RATE_GAP_SECS + 1.0);
    assert_eq!(value(&samples(Some(&first), &later), "net.rx_bps"), None);
    // a counter that went back (wrap, interface replaced) gives nothing for that metric only
    let mut wrapped = parse(fixture!("debian12_second.txt"));
    wrapped.net = Some(ByteCounters { a: 1, b: 1 });
    let s = samples(Some(&first), &wrapped);
    assert_eq!((value(&s, "net.rx_bps"), value(&s, "cpu.percent")), (None, Some(32.3)));
}

#[test]
fn alpine_busybox_output_is_read() {
    let r = parse(fixture!("alpine320.txt"));
    assert_eq!(r.load, Some([0.0, 0.01, 0.05]));
    assert_eq!(r.mem_percent, Some(18.5));
    assert_eq!(r.net, Some(ByteCounters { a: 5_242_880, b: 1_048_576 }));
    assert_eq!(r.disk_io, Some(ByteCounters { a: 320_000 * 512, b: 160_000 * 512 }));
    let mounts: Vec<(&str, f64)> = r.mounts.iter().map(|m| (m.mount.as_str(), m.percent)).collect();
    assert_eq!(mounts, vec![("/", 15.6), ("/boot", 4.6)]);
    assert_eq!(r.cpu, Some(CpuTimes { busy: 2020, total: 72120 }));
}

#[test]
fn an_old_kernel_without_memavailable_and_with_empty_parts() {
    let r = parse(fixture!("old_kernel_no_memavailable.txt"));
    assert_eq!(r.mem_percent, Some(70.0), "free + buffers + cache");
    assert_eq!((r.net, r.disk_io), (None, None), "nothing read is not zero");
    assert!(r.mounts.is_empty());
    let s = samples(None, &r);
    assert_eq!(value(&s, "disk.percent"), None);
}

#[test]
fn hostile_output_gives_nothing_made_up() {
    let r = parse(fixture!("hostile.txt"));
    assert_eq!(r, Reading::default());
    assert!(samples(Some(&r), &r).is_empty());
    assert_eq!(parse(""), Reading::default());
    // a mount point with control characters is cleaned, never stored raw
    let df = "#omnia-df\n/dev/sda1 1000 100 900 10% /data\u{7}x\n";
    assert_eq!(parse(df).mounts, vec![Mount { mount: "/datax".into(), percent: 10.0 }]);
    // at most MAX_MOUNTS partitions
    let many: String = (0..100).map(|i| format!("/dev/sd{i} 1000 100 900 10% /m{i}\n")).collect();
    assert_eq!(parse(&format!("#omnia-df\n{many}")).mounts.len(), MAX_MOUNTS);
}

#[test]
fn whole_disks_are_told_from_partitions() {
    for disk in ["sda", "vdb", "xvda", "nvme0n1", "nvme10n2", "mmcblk0", "hdc"] {
        assert!(whole_disk(disk), "{disk}");
    }
    for part in ["sda1", "nvme0n1p1", "mmcblk0p1", "dm-0", "md0", "loop3", "sr0", "zram0", "nvme", "sd"] {
        assert!(!whole_disk(part), "{part}");
    }
}
