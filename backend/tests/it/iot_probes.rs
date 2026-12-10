// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Omnia IoT probes (session 15 A), without touching the real network: SSDP answers and mDNS packets
//! recorded from common devices are parsed, and the HTTP / UPnP fetches run against loopback servers
//! (`Scope::LanAndLoopback`). Covers: the LOCATION rules (another host, public addresses, schemes),
//! DTD refusal, size caps, no redirects, public addresses refused, the ports parser and a whole run
//! storing its observations.

use omnia_backend_rust::iot::probe::{self, http, mdns, ports, ssdp, Host, Plan, Scope};
use sqlx::sqlite::SqlitePoolOptions;
use sqlx::SqlitePool;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const LOOPBACK: Scope = Scope::LanAndLoopback;

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

// ---------- recorded SSDP answers ----------

const SAMSUNG_TV: &str = "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nDATE: Sun, 08 Nov 2026 18:02:11 GMT\r\nEXT:\r\n\
LOCATION: http://192.168.1.31:9197/dmr\r\nSERVER: SHP, UPnP/1.0, Samsung UPnP SDK/1.0\r\n\
ST: urn:schemas-upnp-org:device:MediaRenderer:1\r\nUSN: uuid:0e9a8b04-00ef-1000-b7a4-a0d0dc1e2f3a::urn:schemas-upnp-org:device:MediaRenderer:1\r\nContent-Length: 0\r\n\r\n";

const CHROMECAST: &str = "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nDATE: Sun, 08 Nov 2026 18:02:11 GMT\r\nEXT:\r\n\
LOCATION: http://192.168.1.40:8008/ssdp/device-desc.xml\r\nOPT: \"http://schemas.upnp.org/upnp/1/0/\"; ns=01\r\n\
SERVER: Linux/3.8.13+, UPnP/1.0, Portable SDK for UPnP devices/1.6.18\r\nX-User-Agent: redsonic\r\n\
ST: urn:dial-multiscreen-org:service:dial:1\r\nUSN: uuid:3e1cc7d5-3f5a-2bd0-e2b4-5b8f7a6c1d2e::urn:dial-multiscreen-org:service:dial:1\r\n\r\n";

const HP_PRINTER: &str = "HTTP/1.1 200 OK\r\nCache-Control: max-age=180\r\nEXT:\r\nLocation: http://192.168.1.60:8080/DevMgmt/DiscoveryTree.xml\r\n\
Server: HP HTTP Server; HP OfficeJet Pro 9010 series - 1KR53A; Serial Number: TH9AB12345; Built:Thu Mar 18, 2021 08:26:36PM {TWWWW2111AR}\r\n\
ST: upnp:rootdevice\r\nUSN: uuid:564e4333-4a38-3434-3934-a0d3c1a2b3c4::upnp:rootdevice\r\n\r\n";

const HUE_ROOT: &str = "HTTP/1.1 200 OK\r\nHOST: 239.255.255.250:1900\r\nEXT:\r\nCACHE-CONTROL: max-age=100\r\n\
LOCATION: http://192.168.1.50:80/description.xml\r\nSERVER: Hue/1.0 UPnP/1.0 IpBridge/1.56.0\r\nhue-bridgeid: 001788FFFE123456\r\n\
ST: upnp:rootdevice\r\nUSN: uuid:2f402f80-da50-11e1-9b23-001788123456::upnp:rootdevice\r\n\r\n";

const HUE_UUID: &str = "HTTP/1.1 200 OK\r\nHOST: 239.255.255.250:1900\r\nEXT:\r\nCACHE-CONTROL: max-age=100\r\n\
LOCATION: http://192.168.1.50:80/other.xml\r\nSERVER: Hue/1.0 UPnP/1.0 IpBridge/1.56.0\r\n\
ST: uuid:2f402f80-da50-11e1-9b23-001788123456\r\nUSN: uuid:2f402f80-da50-11e1-9b23-001788123456\r\n\r\n";

const SHELLY: &str = "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nEXT:\r\nLOCATION: http://192.168.1.70:80/upnp/desc.xml\r\n\
SERVER: Shelly/20230913-112003/v1.14.0-gcb84623 UPnP/1.0\r\nST: urn:schemas-upnp-org:device:Basic:1\r\n\
USN: uuid:shellyplug-s-c45bbe7a1b2c::urn:schemas-upnp-org:device:Basic:1\r\n\r\n";

#[test]
fn ssdp_answers_of_common_devices_are_read() {
    let tv = ssdp::parse_answer(SAMSUNG_TV.as_bytes()).unwrap();
    assert_eq!(tv.server, "SHP, UPnP/1.0, Samsung UPnP SDK/1.0");
    assert_eq!(tv.st, ["urn:schemas-upnp-org:device:MediaRenderer:1"]);
    assert_eq!(tv.location, "http://192.168.1.31:9197/dmr");
    assert!(tv.usn.starts_with("uuid:0e9a8b04"));

    let cast = ssdp::parse_answer(CHROMECAST.as_bytes()).unwrap();
    assert_eq!(cast.st, ["urn:dial-multiscreen-org:service:dial:1"]);
    assert!(cast.server.contains("Portable SDK for UPnP devices"));

    let hp = ssdp::parse_answer(HP_PRINTER.as_bytes()).unwrap();
    assert_eq!(hp.location, "http://192.168.1.60:8080/DevMgmt/DiscoveryTree.xml");
    assert!(hp.server.starts_with("HP HTTP Server; HP OfficeJet Pro 9010"));

    let shelly = ssdp::parse_answer(SHELLY.as_bytes()).unwrap();
    assert!(shelly.usn.contains("shellyplug-s"));

    // the Hue bridge answers once per search target: the root device's LOCATION wins, targets add up
    let mut hue = ssdp::parse_answer(HUE_UUID.as_bytes()).unwrap();
    hue.merge(ssdp::parse_answer(HUE_ROOT.as_bytes()).unwrap());
    assert_eq!(hue.location, "http://192.168.1.50:80/description.xml");
    assert_eq!(hue.st, ["uuid:2f402f80-da50-11e1-9b23-001788123456", "upnp:rootdevice"]);
    assert_eq!(hue.server, "Hue/1.0 UPnP/1.0 IpBridge/1.56.0");

    let stored = ssdp::observations(&hue, None);
    let keys: Vec<&str> = stored.iter().map(|o| o.key.as_str()).collect();
    assert_eq!(keys, ["server", "st", "usn", "location"]);
}

#[test]
fn ssdp_requests_and_broken_packets_are_not_answers() {
    assert_eq!(ssdp::parse_answer(ssdp::SEARCH_REQUEST), None);
    assert_eq!(ssdp::parse_answer(b"NOTIFY * HTTP/1.1\r\nNT: upnp:rootdevice\r\n\r\n"), None);
    assert_eq!(ssdp::parse_answer(b"HTTP/1.1 404 Not Found\r\n\r\n"), None);
    assert_eq!(ssdp::parse_answer(b""), None);
    assert_eq!(ssdp::parse_answer(&[0xff; 64]), None);
    // an answer longer than the cap is cut, not refused
    let long = format!("HTTP/1.1 200 OK\r\nSERVER: {}\r\nLOCATION: http://192.168.1.9/x.xml\r\n\r\n", "A".repeat(5000));
    let answer = ssdp::parse_answer(long.as_bytes()).unwrap();
    assert!(answer.server.len() < ssdp::MAX_ANSWER_BYTES && answer.location.is_empty());
}

// ---------- LOCATION rules ----------

#[test]
fn location_must_be_plain_http_to_the_private_address_that_answered() {
    let tv = ip("192.168.1.31");
    assert!(ssdp::description_url("http://192.168.1.31:9197/dmr", tv, Scope::Lan).is_some());
    // another host, even on the same LAN
    assert!(ssdp::description_url("http://192.168.1.1:9197/dmr", tv, Scope::Lan).is_none());
    // a public host, or a public address answering
    assert!(ssdp::description_url("http://8.8.8.8/desc.xml", tv, Scope::Lan).is_none());
    assert!(ssdp::description_url("http://8.8.8.8/desc.xml", ip("8.8.8.8"), Scope::Lan).is_none());
    // names, other schemes, user info, garbage
    assert!(ssdp::description_url("http://tv.local:9197/dmr", tv, Scope::Lan).is_none());
    assert!(ssdp::description_url("http://192.168.1.31.nip.io/dmr", tv, Scope::Lan).is_none());
    assert!(ssdp::description_url("https://192.168.1.31/dmr", tv, Scope::Lan).is_none());
    assert!(ssdp::description_url("file:///etc/passwd", tv, Scope::Lan).is_none());
    assert!(ssdp::description_url("http://user:pw@192.168.1.31/dmr", tv, Scope::Lan).is_none());
    assert!(ssdp::description_url("", tv, Scope::Lan).is_none());
    // loopback only in the test scope
    assert!(ssdp::description_url("http://127.0.0.1:80/d.xml", ip("127.0.0.1"), Scope::Lan).is_none());
    assert!(ssdp::description_url("http://127.0.0.1:80/d.xml", ip("127.0.0.1"), LOOPBACK).is_some());
}

// ---------- UPnP descriptions ----------

const SAMSUNG_DESCRIPTION: &str = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0" xmlns:sec="http://www.sec.co.kr/dlna" xmlns:dlna="urn:schemas-dlna-org:device-1-0">
 <specVersion><major>1</major><minor>0</minor></specVersion>
 <device>
  <deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType>
  <dlna:X_DLNADOC>DMR-1.50</dlna:X_DLNADOC>
  <friendlyName>[TV] Samsung Q60 Series (55)</friendlyName>
  <manufacturer>Samsung Electronics</manufacturer>
  <manufacturerURL>http://www.samsung.com/sec</manufacturerURL>
  <modelDescription>Samsung TV DMR</modelDescription>
  <modelName>QE55Q60TAU</modelName>
  <modelNumber>AllShare1.0</modelNumber>
  <serialNumber>0AB12CDE345678F</serialNumber>
  <UDN>uuid:0e9a8b04-00ef-1000-b7a4-a0d0dc1e2f3a</UDN>
  <sec:deviceID>AB12CDE345678</sec:deviceID>
  <deviceList><device><modelName>Nested must be ignored</modelName></device></deviceList>
 </device>
</root>"#;

const HUE_DESCRIPTION: &str = r#"<?xml version="1.0" encoding="UTF-8" ?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
<specVersion><major>1</major><minor>0</minor></specVersion>
<URLBase>http://192.168.1.50:80/</URLBase>
<device>
<deviceType>urn:schemas-upnp-org:device:Basic:1</deviceType>
<friendlyName>Philips hue (192.168.1.50)</friendlyName>
<manufacturer>Signify</manufacturer>
<modelDescription>Philips hue Personal Wireless Lighting</modelDescription>
<modelName>Philips hue bridge 2015</modelName>
<modelNumber>BSB002</modelNumber>
<serialNumber>001788123456</serialNumber>
<UDN>uuid:2f402f80-da50-11e1-9b23-001788123456</UDN>
</device>
</root>"#;

const DTD_DESCRIPTION: &str = r#"<?xml version="1.0"?>
<!DOCTYPE root [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;">]>
<root><device><manufacturer>&lol2;</manufacturer><modelName>X</modelName></device></root>"#;

#[test]
fn descriptions_give_the_root_device_and_hide_the_serial() {
    let tv = ssdp::parse_description(SAMSUNG_DESCRIPTION.as_bytes()).unwrap();
    assert_eq!(tv.manufacturer, "Samsung Electronics");
    assert_eq!(tv.model_name, "QE55Q60TAU");
    assert_eq!(tv.model_number, "AllShare1.0");
    assert_eq!(tv.model_description, "Samsung TV DMR");
    assert_eq!(tv.device_type, "urn:schemas-upnp-org:device:MediaRenderer:1");
    assert_eq!(tv.friendly_name, "[TV] Samsung Q60 Series (55)");

    let hue = ssdp::parse_description(HUE_DESCRIPTION.as_bytes()).unwrap();
    assert_eq!((hue.manufacturer.as_str(), hue.model_number.as_str()), ("Signify", "BSB002"));
    let answer = ssdp::parse_answer(HUE_ROOT.as_bytes()).unwrap();
    let stored = ssdp::observations(&answer, Some(&hue));
    let serial = stored.iter().find(|o| o.key == "serial_hash").unwrap();
    assert_eq!(serial.value, ssdp::serial_hash("001788123456"));
    assert_eq!(serial.value.len(), 64);
    assert!(stored.iter().all(|o| !o.value.contains("001788123456") || o.key == "usn"));
    assert!(stored.iter().all(|o| omnia_backend_rust::iot::evidence::is_known_key(o.source, &o.key)), "{stored:?}");
}

#[test]
fn firmware_is_read_when_present() {
    let xml = "<root><device><manufacturer>AVM</manufacturer><modelName>FRITZ!Box 7590</modelName>\
               <softwareVersion>7.57</softwareVersion></device></root>";
    assert_eq!(ssdp::parse_description(xml.as_bytes()).unwrap().firmware, "7.57");
}

#[test]
fn a_description_with_a_dtd_is_refused() {
    assert_eq!(ssdp::parse_description(DTD_DESCRIPTION.as_bytes()), Err("XML with a DTD refused"));
}

#[test]
fn an_oversized_description_is_cut_at_64_kb() {
    let fields = "<root><device><manufacturer>Bosch</manufacturer>";
    let padding = format!("<x>{}</x>", "p".repeat(100_000));
    let late = "<modelName>Read after the cap</modelName></device></root>";
    let desc = ssdp::parse_description(format!("{fields}{padding}{late}").as_bytes()).unwrap();
    assert_eq!(desc.manufacturer, "Bosch");
    assert_eq!(desc.model_name, "", "nothing after 64 KB is read");
}

// ---------- recorded mDNS answers ----------

/// A DNS response builder (owner names written in full, PTR targets may point back at them).
struct Dns {
    buf: Vec<u8>,
    answers: u16,
}

impl Dns {
    fn new() -> Self {
        // id 0, flags: response + authoritative, 0 questions
        Dns { buf: vec![0, 0, 0x84, 0, 0, 0, 0, 0, 0, 0, 0, 0], answers: 0 }
    }

    fn name(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    /// One record; returns the offset of its owner name.
    fn record(&mut self, owner: &str, kind: u16, rdata: &[u8]) -> usize {
        let at = self.buf.len();
        self.buf.extend(Self::name(owner));
        self.buf.extend_from_slice(&kind.to_be_bytes());
        self.buf.extend_from_slice(&[0x80, 1, 0, 0, 0, 10]);
        self.buf.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        self.buf.extend_from_slice(rdata);
        self.answers += 1;
        at
    }

    /// PTR from a service type to `instance.<service type>`, the suffix compressed.
    fn ptr(&mut self, service_type: &str, instance: &str) {
        let at = self.buf.len();
        let mut rdata = vec![instance.len() as u8];
        rdata.extend_from_slice(instance.as_bytes());
        rdata.extend_from_slice(&[0xC0 | (at >> 8) as u8, at as u8]);
        self.record(service_type, 12, &rdata);
    }

    fn txt(&mut self, owner: &str, items: &[&str]) {
        let mut rdata = Vec::new();
        for item in items {
            rdata.push(item.len() as u8);
            rdata.extend_from_slice(item.as_bytes());
        }
        self.record(owner, 16, &rdata);
    }

    fn srv(&mut self, owner: &str, port: u16, target: &str) {
        let mut rdata = vec![0, 0, 0, 0];
        rdata.extend_from_slice(&port.to_be_bytes());
        rdata.extend(Self::name(target));
        self.record(owner, 33, &rdata);
    }

    fn packet(mut self) -> Vec<u8> {
        let n = self.answers.to_be_bytes();
        self.buf[6] = n[0];
        self.buf[7] = n[1];
        self.buf
    }
}

#[test]
fn mdns_answers_of_common_devices_are_read() {
    // Chromecast
    let mut dns = Dns::new();
    dns.ptr("_googlecast._tcp.local", "Chromecast-1a2b3c4d5e6f");
    dns.txt("Chromecast-1a2b3c4d5e6f._googlecast._tcp.local", &["id=1a2b3c4d5e6f", "cd=AB12", "rm=", "ve=05", "md=Chromecast", "ic=/setup/icon.png", "fn=Living Room TV", "ca=201221", "st=0", "bs=FA8F", "nf=1", "rs="]);
    dns.srv("Chromecast-1a2b3c4d5e6f._googlecast._tcp.local", 8009, "1a2b3c4d-5e6f.local");
    let cast = mdns::parse_response(&dns.packet()).unwrap();
    assert_eq!(cast.services, ["_googlecast._tcp"]);
    assert_eq!(cast.instance, "Chromecast-1a2b3c4d5e6f");
    assert_eq!(cast.txt, [("md".to_string(), "Chromecast".to_string()), ("fn".to_string(), "Living Room TV".to_string())]);

    // HP printer: three services, IPP TXT keys
    let mut dns = Dns::new();
    dns.ptr("_ipp._tcp.local", "HP OfficeJet Pro 9010 series [5A1B2C]");
    dns.ptr("_printer._tcp.local", "HP OfficeJet Pro 9010 series [5A1B2C]");
    dns.ptr("_pdl-datastream._tcp.local", "HP OfficeJet Pro 9010 series [5A1B2C]");
    dns.txt("HP OfficeJet Pro 9010 series [5A1B2C]._ipp._tcp.local", &["txtvers=1", "ty=HP OfficeJet Pro 9010 series", "usb_MFG=HP", "product=(HP OfficeJet Pro 9010 series)", "UUID=564e4333-4a38-3434"]);
    let hp = mdns::parse_response(&dns.packet()).unwrap();
    assert_eq!(hp.services, ["_ipp._tcp", "_printer._tcp", "_pdl-datastream._tcp"]);
    assert_eq!(hp.instance, "HP OfficeJet Pro 9010 series [5A1B2C]");
    assert_eq!(hp.txt, [("ty".to_string(), "HP OfficeJet Pro 9010 series".to_string())]);

    // Hue bridge (HomeKit too: rpVr kept in lower case)
    let mut dns = Dns::new();
    dns.ptr("_hue._tcp.local", "Philips Hue - 123456");
    dns.txt("Philips Hue - 123456._hue._tcp.local", &["bridgeid=001788fffe123456", "modelid=BSB002"]);
    dns.ptr("_hap._tcp.local", "Philips hue - 123456");
    dns.txt("Philips hue - 123456._hap._tcp.local", &["c#=12", "md=BSB002", "rpVr=1.1", "ci=2"]);
    let hue = mdns::parse_response(&dns.packet()).unwrap();
    assert_eq!(hue.services, ["_hue._tcp", "_hap._tcp"]);
    assert_eq!(hue.instance, "Philips Hue - 123456");
    assert_eq!(hue.txt, [("md".to_string(), "BSB002".to_string()), ("rpvr".to_string(), "1.1".to_string())]);

    // Shelly Plus 1PM: answers the meta query and its own types
    let mut dns = Dns::new();
    dns.record("_services._dns-sd._udp.local", 12, &Dns::name("_shelly._tcp.local"));
    dns.record("_services._dns-sd._udp.local", 12, &Dns::name("_http._tcp.local"));
    dns.ptr("_shelly._tcp.local", "shellyplus1pm-a8032ab12345");
    dns.txt("shellyplus1pm-a8032ab12345._shelly._tcp.local", &["gen=2", "app=Plus1PM", "ver=1.0.8"]);
    let shelly = mdns::parse_response(&dns.packet()).unwrap();
    assert_eq!(shelly.services, ["_shelly._tcp", "_http._tcp"]);
    assert_eq!(shelly.instance, "shellyplus1pm-a8032ab12345");
    assert!(shelly.txt.is_empty());

    let stored = mdns::observations(&hp);
    assert!(stored.iter().all(|o| omnia_backend_rust::iot::evidence::is_known_key(o.source, &o.key)), "{stored:?}");
    assert_eq!(stored[0].value, "_ipp._tcp,_printer._tcp,_pdl-datastream._tcp");
}

#[test]
fn samsung_tv_mdns_and_merging_answers() {
    let mut dns = Dns::new();
    dns.ptr("_airplay._tcp.local", "Samsung Q60 Series (55)");
    dns.txt("Samsung Q60 Series (55)._airplay._tcp.local", &["manufacturer=Samsung", "model=QE55Q60TAU", "fv=p20.T-NKMAKUC-1340.3", "deviceid=A0:D0:DC:1E:2F:3A"]);
    let first = mdns::parse_response(&dns.packet()).unwrap();
    let mut dns = Dns::new();
    dns.ptr("_raop._tcp.local", "A0D0DC1E2F3A@Samsung Q60 Series (55)");
    dns.txt("A0D0DC1E2F3A@Samsung Q60 Series (55)._raop._tcp.local", &["md=QE55Q60TAU", "model=Other"]);
    let mut tv = first.clone();
    tv.merge(mdns::parse_response(&dns.packet()).unwrap());
    assert_eq!(tv.services, ["_airplay._tcp", "_raop._tcp"]);
    assert_eq!(tv.instance, "Samsung Q60 Series (55)");
    let get = |k: &str| tv.txt.iter().find(|(key, _)| key == k).map(|(_, v)| v.as_str());
    assert_eq!((get("manufacturer"), get("model"), get("fv"), get("md")), (Some("Samsung"), Some("QE55Q60TAU"), Some("p20.T-NKMAKUC-1340.3"), Some("QE55Q60TAU")));
}

#[test]
fn hostile_mdns_packets_do_not_hang_or_panic() {
    // a query is not an answer
    assert_eq!(mdns::parse_response(&mdns::query_packet()), None);
    assert_eq!(mdns::parse_response(&[0x84]), None);
    // a name that points at itself
    let mut looped = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
    looped.extend_from_slice(&[0xC0, 12, 0, 12, 0, 1, 0, 0, 0, 10, 0, 2, 0xC0, 12]);
    assert_eq!(mdns::parse_response(&looped).unwrap(), mdns::Found::default());
    // a record longer than the packet, a huge answer count
    let mut cut = Dns::new();
    cut.txt("x._hue._tcp.local", &["md=A"]);
    let mut bytes = cut.packet();
    bytes[6] = 0xff;
    bytes.truncate(bytes.len() - 2);
    assert!(mdns::parse_response(&bytes).unwrap().txt.is_empty());
    // invalid service names are not services
    let mut dns = Dns::new();
    dns.record("_services._dns-sd._udp.local", 12, &Dns::name("<script>._tcp.local"));
    assert!(mdns::parse_response(&dns.packet()).unwrap().services.is_empty());
}

#[test]
fn the_mdns_query_asks_for_the_meta_query_and_every_service_type() {
    let packet = mdns::query_packet();
    assert_eq!(u16::from_be_bytes([packet[4], packet[5]]) as usize, 1 + mdns::SERVICE_TYPES.len());
    let text = String::from_utf8_lossy(&packet);
    for service in ["_services", "_googlecast", "_shelly", "_esphomelib", "_afpovertcp"] {
        assert!(text.contains(service), "{service}");
    }
    assert!(packet.len() < 1200, "one small datagram");
}

// ---------- loopback servers ----------

/// A one-answer-per-connection HTTP server on `addr`; counts its connections.
async fn serve(addr: &str, answer: Vec<u8>) -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind((addr, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            let answer = answer.clone();
            tokio::spawn(async move {
                let mut request = [0u8; 2048];
                let _ = socket.read(&mut request).await;
                let _ = socket.write_all(&answer).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    (port, hits)
}

fn http_answer(headers: &str, body: &str) -> Vec<u8> {
    format!("HTTP/1.1 200 OK\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).into_bytes()
}

// binds 127.0.0.2: macOS has only 127.0.0.1 on its loopback interface
#[cfg(not(target_os = "macos"))]
#[tokio::test]
async fn the_description_is_fetched_from_the_answering_host_only() {
    let client = http::client().unwrap();
    let (port, hits) = serve("127.0.0.1", http_answer("Content-Type: text/xml\r\n", HUE_DESCRIPTION)).await;
    let answer = ssdp::Answer { location: format!("http://127.0.0.1:{port}/description.xml"), ..Default::default() };
    let desc = ssdp::describe(&client, &answer, ip("127.0.0.1"), LOOPBACK).await.unwrap();
    assert_eq!(desc.model_name, "Philips hue bridge 2015");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // the same LOCATION answered from another address is never fetched
    assert!(ssdp::describe(&client, &answer, ip("127.0.0.2"), LOOPBACK).await.is_none());
    // and a LOCATION naming another host is never fetched either
    let (other_port, other_hits) = serve("127.0.0.2", http_answer("", HUE_DESCRIPTION)).await;
    let elsewhere = ssdp::Answer { location: format!("http://127.0.0.2:{other_port}/description.xml"), ..Default::default() };
    assert!(ssdp::describe(&client, &elsewhere, ip("127.0.0.1"), LOOPBACK).await.is_none());
    // outside the test scope even the answering loopback host is refused
    assert!(ssdp::describe(&client, &answer, ip("127.0.0.1"), Scope::Lan).await.is_none());
    assert_eq!(other_hits.load(Ordering::SeqCst), 0);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_served_description_with_a_dtd_is_refused() {
    let client = http::client().unwrap();
    let (port, hits) = serve("127.0.0.1", http_answer("", DTD_DESCRIPTION)).await;
    let answer = ssdp::Answer { location: format!("http://127.0.0.1:{port}/d.xml"), ..Default::default() };
    assert!(ssdp::describe(&client, &answer, ip("127.0.0.1"), LOOPBACK).await.is_none());
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn http_reads_server_and_title_and_follows_no_redirect() {
    let client = http::client().unwrap();
    let page = "<html><head><meta charset=utf-8><TITLE>Hikvision &amp; Co\n Web</TITLE></head><body>login</body></html>";
    let (port, _) = serve("127.0.0.1", http_answer("Server: App-webs/\r\nContent-Type: text/html\r\n", page)).await;
    let read = http::get_root(&client, ip("127.0.0.1"), port, false, LOOPBACK).await.unwrap();
    assert_eq!(read.server, "App-webs/");
    assert_eq!(read.title, "Hikvision & Co Web");
    assert_eq!(read.certificate, None);

    let (target_port, target_hits) = serve("127.0.0.1", http_answer("", "<title>moved here</title>")).await;
    let redirect = format!("HTTP/1.1 302 Found\r\nServer: lighttpd/1.4.59\r\nLocation: http://127.0.0.1:{target_port}/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    let (port, _) = serve("127.0.0.1", redirect.into_bytes()).await;
    let read = http::get_root(&client, ip("127.0.0.1"), port, false, LOOPBACK).await.unwrap();
    assert_eq!((read.server.as_str(), read.title.as_str()), ("lighttpd/1.4.59", ""));
    assert_eq!(target_hits.load(Ordering::SeqCst), 0, "redirects are not followed");
}

#[tokio::test]
async fn an_oversized_http_answer_is_cut_at_16_kb() {
    let client = http::client().unwrap();
    let body = format!("{}<title>after the cap</title>", "x".repeat(1_000_000));
    let (port, _) = serve("127.0.0.1", http_answer("Server: big\r\n", &body)).await;
    let read = http::get_root(&client, ip("127.0.0.1"), port, false, LOOPBACK).await.unwrap();
    assert_eq!((read.server.as_str(), read.title.as_str()), ("big", ""));
    let response = client.get(format!("http://127.0.0.1:{port}/")).send().await.unwrap();
    assert_eq!(http::read_capped(response, http::HEAD_MAX_BYTES).await.len(), http::HEAD_MAX_BYTES);
    // a title cut by the cap is still read up to the cap
    assert_eq!(http::title_of(b"<html><title>Cut tit").as_deref(), Some("Cut tit"));
}

#[tokio::test]
async fn public_addresses_are_never_probed() {
    let client = http::client().unwrap();
    let started = Instant::now();
    for public in ["8.8.8.8", "1.1.1.1", "2001:4860:4860::8888"] {
        assert!(http::get_root(&client, ip(public), 80, false, Scope::Lan).await.is_none());
        assert!(ports::open_ports(ip(public), &[80, 443], Scope::Lan).await.is_empty());
        assert!(ssdp::describe(&client, &ssdp::Answer { location: format!("http://{public}/d.xml"), ..Default::default() }, ip(public), Scope::Lan).await.is_none());
    }
    assert!(started.elapsed() < Duration::from_millis(200), "refused before any connection");
    let pool = pool().await;
    let hosts = vec![Host { ip: "8.8.8.8".into(), mac: "AA:BB:CC:DD:EE:01".into() }, Host { ip: "100.64.1.2".into(), mac: "AA:BB:CC:DD:EE:02".into() }];
    assert_eq!(probe::probe_hosts(&pool, hosts, &Plan::lan(false), None).await, 0);
    assert!(probe::lan_targets(&[Host { ip: "203.0.113.5".into(), mac: "AA:BB:CC:DD:EE:03".into() }], Scope::Lan, 8).is_empty());
}

// ---------- ports ----------

#[test]
fn ports_parser_reads_and_writes_open_ports() {
    let stored = ports::observations(&[7547, 23, 23, 22, 80], &[443, 23]);
    let pairs: Vec<(&str, &str)> = stored.iter().map(|o| (o.key.as_str(), o.value.as_str())).collect();
    assert_eq!(pairs, [("port.7547", "open"), ("port.23", "open"), ("port.80", "open"), ("port.443", "closed")]);
    assert!(stored.iter().all(|o| o.source == "ports"));

    let rows = [("port.23", "open"), ("port.8080", " open "), ("port.443", "closed"), ("port.22", "open"), ("port.x", "open"), ("port.99999", "open"), ("other", "open"), ("port.23", "open")];
    assert_eq!(ports::parse_open(rows), [23, 8080]);
}

#[tokio::test]
async fn open_ports_are_found_on_loopback_only_in_the_test_scope() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let open = listener.local_addr().unwrap().port();
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
    assert_eq!(ports::open_ports(ip("127.0.0.1"), &[open, closed], LOOPBACK).await, [open]);
    assert!(ports::open_ports(ip("127.0.0.1"), &[open], Scope::Lan).await.is_empty());
}

// ---------- a whole run ----------

async fn pool() -> SqlitePool {
    SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap()
}

#[tokio::test]
async fn a_run_stores_what_the_host_says_with_serials_hidden() {
    let server = "HP HTTP Server; HP OfficeJet Pro 9010 series - 1KR53A; Serial Number: TH9AB12345; Built:Thu Mar 18, 2021";
    let page = "<title>HP OfficeJet Pro 9010\u{202E} series</title>";
    let (port, hits) = serve("127.0.0.1", http_answer(&format!("Server: {server}\r\n"), page)).await;
    let plan = Plan { scope: LOOPBACK, discovery: false, ports: vec![port], web_ports: vec![(port, false)], ..Plan::lan(true) };
    let pool = pool().await;
    let hosts = vec![Host { ip: "127.0.0.1".into(), mac: "a0:d3:c1:a2:b3:c4".into() }];
    assert_eq!(probe::probe_hosts(&pool, hosts, &plan, None).await, 1);
    // the port check (a bare handshake) and one GET
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    let rows: Vec<(String, String, String, String)> = sqlx::query_as("SELECT mac, source, key, value FROM iot_observations ORDER BY source, key").fetch_all(&pool).await.unwrap();
    assert_eq!(
        rows,
        [
            ("A0:D3:C1:A2:B3:C4".into(), "http".into(), "server".into(), "HP HTTP Server; HP OfficeJet Pro 9010 series - 1KR53A; Serial Number: [hidden]; Built:Thu Mar 18, 2021".into()),
            ("A0:D3:C1:A2:B3:C4".into(), "http".into(), "title".into(), "HP OfficeJet Pro 9010 series".into()),
        ]
    );
}

// ---------- TLS certificate names ----------

/// A self-signed camera-like certificate (EC P-256), generated for this test.
const CAMERA_CERT_B64: &str = "MIICEzCCAbmgAwIBAgIUNKwt9t20g2KYy1l23fdciUJSJdEwCgYIKoZIzj0EAwIwXzELMAkGA1UEBhMCQ04xODA2BgNVBAoML0hhbmd6aG91IEhpa3Zpc2lvbiBEaWdpdGFsIFRlY2hub2xvZ3kgQ28uLCBMdGQuMRYwFAYDVQQDDA1JUEMtRFMyQ0QyMTQzMB4XDTI2MTEwOTEyMzY1OFoXDTM2MTEwNjEyMzY1OFowXzELMAkGA1UEBhMCQ04xODA2BgNVBAoML0hhbmd6aG91IEhpa3Zpc2lvbiBEaWdpdGFsIFRlY2hub2xvZ3kgQ28uLCBMdGQuMRYwFAYDVQQDDA1JUEMtRFMyQ0QyMTQzMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE44+sXAMKkatLJxz4EQPpqUNC72O5uwdMfYOHYy0jLPaqF8zNSoNWIRwGnHEn6rKSHmEnNZJWcG00ARKjPYKFRaNTMFEwHQYDVR0OBBYEFM8j6u+iI+SoxXMkepZd7Ju884tQMB8GA1UdIwQYMBaAFM8j6u+iI+SoxXMkepZd7Ju884tQMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIgTbL/whoIljFmQEX2Y+NaQiDvXvy6nlmFQ89JR5E547UCIQD7bfLFOPhNDV+tOQMXEUINF5hjwbzGm31hjZoHw4Usug==";

#[test]
fn certificate_names_are_read_without_trusting_the_certificate() {
    use base64::Engine;
    let der = base64::engine::general_purpose::STANDARD.decode(CAMERA_CERT_B64).unwrap();
    let names = http::certificate_names(&der).unwrap();
    assert_eq!(names.subject_cn, "IPC-DS2CD2143");
    assert_eq!(names.subject_o, "Hangzhou Hikvision Digital Technology Co., Ltd.");
    assert_eq!(names.issuer_o, "Hangzhou Hikvision Digital Technology Co., Ltd.");
    let page = http::Page { certificate: Some(der.clone()), ..Default::default() };
    let keys: Vec<String> = http::observations(&[page]).into_iter().map(|o| format!("{}.{}", o.source, o.key)).collect();
    assert_eq!(keys, ["tls.subject_cn", "tls.subject_o", "tls.issuer_o"]);
    // garbage and cut certificates give nothing, without panicking
    assert_eq!(http::certificate_names(&der[..40]), None);
    assert_eq!(http::certificate_names(b"not a certificate"), None);
    assert_eq!(http::certificate_names(&[]), None);
}

// ---------- direct (unicast) SSDP / mDNS queries ----------

type Queries = Arc<std::sync::Mutex<Vec<Vec<u8>>>>;

/// A UDP server on `addr` that answers every datagram it receives with `answer`, sent from
/// `reply_from` (another address) when given. It records the queries. It never joins a multicast
/// group: it answers unicast queries only.
async fn udp_responder(addr: &str, answer: Vec<u8>, reply_from: Option<&str>) -> (u16, Queries) {
    let socket = tokio::net::UdpSocket::bind((addr, 0)).await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let other = match reply_from {
        Some(other) => Some(tokio::net::UdpSocket::bind((other, 0)).await.unwrap()),
        None => None,
    };
    let queries: Queries = Arc::default();
    let seen = queries.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buf).await {
            seen.lock().unwrap().push(buf[..len].to_vec());
            let sender = other.as_ref().unwrap_or(&socket);
            let _ = sender.send_to(&answer, from).await;
        }
    });
    (port, queries)
}

fn chromecast_mdns() -> Vec<u8> {
    let mut dns = Dns::new();
    dns.ptr("_googlecast._tcp.local", "Chromecast-1a2b3c4d5e6f");
    dns.txt("Chromecast-1a2b3c4d5e6f._googlecast._tcp.local", &["md=Chromecast", "fn=Living Room TV"]);
    dns.packet()
}

const WAIT: Duration = ssdp::UNICAST_WAIT;

// binds 127.0.0.2: macOS has only 127.0.0.1 on its loopback interface
#[cfg(not(target_os = "macos"))]
#[tokio::test]
async fn ssdp_asks_each_host_directly_and_reads_only_its_answers() {
    let (port, queries) = udp_responder("127.0.0.1", HUE_ROOT.as_bytes().to_vec(), None).await;
    let target = (ip("127.0.0.1"), port).into();
    let answer = ssdp::search_unicast(target, LOOPBACK, WAIT).await.unwrap();
    assert_eq!(answer.server, "Hue/1.0 UPnP/1.0 IpBridge/1.56.0");
    assert_eq!(answer.location, "http://192.168.1.50:80/description.xml");
    let sent: Vec<String> = queries.lock().unwrap().iter().map(|q| String::from_utf8_lossy(q).into_owned()).collect();
    assert_eq!(sent.len(), 2);
    assert!(sent[0].starts_with("M-SEARCH * HTTP/1.1\r\n") && sent[0].contains(&format!("HOST: 127.0.0.1:{port}\r\n")));
    assert!(sent[0].contains("ST: ssdp:all\r\n") && sent[1].contains("ST: urn:dial-multiscreen-org:service:dial:1\r\n"));

    // an answer sent from another address is never read
    let (port, queries) = udp_responder("127.0.0.1", HUE_ROOT.as_bytes().to_vec(), Some("127.0.0.2")).await;
    assert_eq!(ssdp::search_unicast((ip("127.0.0.1"), port).into(), LOOPBACK, Duration::from_millis(400)).await, None);
    assert_eq!(queries.lock().unwrap().len(), 2, "the query went out, the stray answer was ignored");
    // outside the scope nothing is sent
    let (port, queries) = udp_responder("127.0.0.1", HUE_ROOT.as_bytes().to_vec(), None).await;
    assert_eq!(ssdp::search_unicast((ip("127.0.0.1"), port).into(), Scope::Lan, WAIT).await, None);
    assert!(ssdp::search_unicast((ip("8.8.8.8"), 1900).into(), Scope::Lan, WAIT).await.is_none());
    assert!(queries.lock().unwrap().is_empty());
}

// binds 127.0.0.2: macOS has only 127.0.0.1 on its loopback interface
#[cfg(not(target_os = "macos"))]
#[tokio::test]
async fn mdns_asks_each_host_directly_and_reads_only_its_answers() {
    let (port, queries) = udp_responder("127.0.0.1", chromecast_mdns(), None).await;
    let found = mdns::query_unicast((ip("127.0.0.1"), port).into(), LOOPBACK, WAIT).await.unwrap();
    assert_eq!(found.services, ["_googlecast._tcp"]);
    assert_eq!(found.instance, "Chromecast-1a2b3c4d5e6f");
    assert_eq!(queries.lock().unwrap().as_slice(), [mdns::query_packet()], "the same question set, once");

    let (port, _) = udp_responder("127.0.0.1", chromecast_mdns(), Some("127.0.0.2")).await;
    assert_eq!(mdns::query_unicast((ip("127.0.0.1"), port).into(), LOOPBACK, Duration::from_millis(400)).await, None);
    assert!(mdns::query_unicast((ip("1.1.1.1"), 5353).into(), Scope::Lan, WAIT).await.is_none());
}

#[tokio::test]
async fn a_host_without_ssdp_or_mdns_does_not_hold_the_probe() {
    // nothing listens: the refusal ends the wait long before UNICAST_WAIT
    let closed = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
    let started = Instant::now();
    let (ssdp_none, mdns_none) = tokio::join!(
        ssdp::search_unicast((ip("127.0.0.1"), closed).into(), LOOPBACK, WAIT),
        mdns::query_unicast((ip("127.0.0.1"), closed).into(), LOOPBACK, WAIT)
    );
    assert_eq!((ssdp_none, mdns_none), (None, None));
    assert!(started.elapsed() < Duration::from_millis(1000), "{:?}", started.elapsed());
}

#[tokio::test]
async fn a_run_reads_ssdp_upnp_and_mdns_from_hosts_that_answer_only_unicast() {
    let (http_port, desc_hits) = serve("127.0.0.1", http_answer("Content-Type: text/xml\r\n", HUE_DESCRIPTION)).await;
    let ssdp_answer = HUE_ROOT.replace("http://192.168.1.50:80/description.xml", &format!("http://127.0.0.1:{http_port}/description.xml"));
    let (ssdp_port, _) = udp_responder("127.0.0.1", ssdp_answer.into_bytes(), None).await;
    let (mdns_port, _) = udp_responder("127.0.0.1", chromecast_mdns(), None).await;
    let plan = Plan { scope: LOOPBACK, discovery: true, ssdp_port, mdns_port, ports: vec![], web_ports: vec![], ..Plan::lan(false) };
    let pool = pool().await;
    let hosts = vec![Host { ip: "127.0.0.1".into(), mac: "00:17:88:12:34:56".into() }];
    // no local address: the multicast round is skipped, only the direct queries run
    assert_eq!(probe::probe_hosts(&pool, hosts, &plan, None).await, 1);
    assert_eq!(desc_hits.load(Ordering::SeqCst), 1);
    let rows: Vec<(String, String, String)> = sqlx::query_as("SELECT source, key, value FROM iot_observations ORDER BY source, key").fetch_all(&pool).await.unwrap();
    let get = |source: &str, key: &str| rows.iter().find(|r| r.0 == source && r.1 == key).map(|r| r.2.clone());
    assert_eq!(get("ssdp", "server").as_deref(), Some("Hue/1.0 UPnP/1.0 IpBridge/1.56.0"));
    assert_eq!(get("upnp", "model_name").as_deref(), Some("Philips hue bridge 2015"));
    assert_eq!(get("upnp", "serial_hash"), Some(ssdp::serial_hash("001788123456")));
    assert_eq!(get("mdns", "service").as_deref(), Some("_googlecast._tcp"));
    assert_eq!(get("mdns", "md").as_deref(), Some("Chromecast"));
}

// ---------- absent values ----------

#[tokio::test]
async fn absent_or_null_values_are_not_stored() {
    // a router answering `Server: null` and no title, another port with no Server header at all
    let (null_port, _) = serve("127.0.0.1", http_answer("Server: null\r\n", "<html><body>login</body></html>")).await;
    let (bare_port, _) = serve("127.0.0.1", b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\nConnection: close\r\n\r\n<title></title>".to_vec()).await;
    let plan = Plan { scope: LOOPBACK, discovery: false, ports: vec![null_port, bare_port], web_ports: vec![(null_port, false), (bare_port, false)], ..Plan::lan(false) };
    let pool = pool().await;
    let hosts = vec![Host { ip: "127.0.0.1".into(), mac: "AA:BB:CC:00:00:01".into() }];
    assert_eq!(probe::probe_hosts(&pool, hosts, &plan, None).await, 1);
    // nothing was worth storing, so the run may not even have created the table
    omnia_backend_rust::iot::db::ensure_schema(&pool).await.unwrap();
    let rows: Vec<(String, String)> = sqlx::query_as("SELECT key, value FROM iot_observations WHERE source = 'http'").fetch_all(&pool).await.unwrap();
    assert!(rows.is_empty(), "{rows:?}");

    // the first meaningful value wins over a placeholder on another port
    let pages = [http::Page { server: "null".into(), ..Default::default() }, http::Page { server: "nginx".into(), title: "(null)".into(), ..Default::default() }];
    let stored: Vec<(String, String)> = http::observations(&pages).into_iter().map(|o| (o.key, o.value)).collect();
    assert_eq!(stored, [("server".to_string(), "nginx".to_string())]);
    // SSDP headers and mDNS TXT values too
    let answer = ssdp::parse_answer(b"HTTP/1.1 200 OK\r\nSERVER: null\r\nUSN: \r\nLOCATION: http://192.168.1.9/d.xml\r\nST: upnp:rootdevice\r\n\r\n").unwrap();
    assert_eq!((answer.server.as_str(), answer.usn.as_str()), ("", ""));
    let keys: Vec<String> = ssdp::observations(&answer, None).into_iter().map(|o| o.key).collect();
    assert_eq!(keys, ["st", "location"]);
    let mut dns = Dns::new();
    dns.txt("x._hue._tcp.local", &["md=null", "fn=Kitchen"]);
    assert_eq!(mdns::parse_response(&dns.packet()).unwrap().txt, [("fn".to_string(), "Kitchen".to_string())]);
}
