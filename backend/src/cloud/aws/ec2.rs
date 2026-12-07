// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! EC2 (Query API, version 2016-11-15): regions, instances → `vm`, security groups → `firewall`,
//! volumes → `disk`, own snapshots → `snapshot`, Elastic IPs → `public_ip`. Network interfaces are read
//! only to know what each security group is attached to.

use super::request::{region_ok, Api, Ctx};
use super::xml::Node;
use super::{paged, resource, unique, Sink, HOME_REGION, MAX_REGIONS};
use crate::cloud::model::{clean, CollectError};
use serde_json::{json, Value};
use std::collections::HashMap;

const VERSION: &str = "2016-11-15";
const PAGE: &str = "200";
const INSTANCE_PAGE: &str = "100";

fn api<'a>(action: &'static str, region: &'a str) -> Api<'a> {
    Api { service: "ec2", version: VERSION, action, region }
}

fn tag_name(item: &Node) -> &str {
    item.list(&["tagSet"], "item").find(|t| t.text_at(&["key"]) == "Name").map(|t| t.text_at(&["value"])).unwrap_or("")
}

/// The enabled regions (`DescribeRegions` lists only opted-in ones by default). On failure: the home
/// region alone, and `DescribeRegions` in `not_checked`.
pub async fn enabled_regions(ctx: &Ctx<'_>, sink: &mut Sink) -> Vec<String> {
    let call = api("DescribeRegions", HOME_REGION);
    match ctx.query(&call, &[]).await {
        Ok(root) => {
            let regions = parse_regions(&root);
            if regions.is_empty() {
                vec![HOME_REGION.to_string()]
            } else {
                regions
            }
        }
        Err(error) => {
            sink.deny(call.name(), error);
            vec![HOME_REGION.to_string()]
        }
    }
}

pub fn parse_regions(root: &Node) -> Vec<String> {
    let mut regions: Vec<String> = Vec::new();
    for item in root.list(&["regionInfo"], "item") {
        let opted_in = matches!(item.text_at(&["optInStatus"]), "" | "opt-in-not-required" | "opted-in");
        let name = item.text_at(&["regionName"]);
        if opted_in && region_ok(name) && !regions.iter().any(|r| r == name) && regions.len() < MAX_REGIONS {
            regions.push(name.to_string());
        }
    }
    regions
}

/// Everything EC2 in one region.
pub async fn collect_region(ctx: &Ctx<'_>, region: &str, sink: &mut Sink) {
    // security group id → what it is attached to (instance ids, or interface ids for other services)
    let mut attached: HashMap<String, Vec<String>> = HashMap::new();
    let call = api("DescribeInstances", region);
    paged(ctx, sink, &call, &[("MaxResults", INSTANCE_PAGE.into())], "NextToken", &["nextToken"], |page, sink| {
        for reservation in page.list(&["reservationSet"], "item") {
            for item in reservation.list(&["instancesSet"], "item") {
                let vm = instance(item, region);
                for group in vm.data["firewall_ids"].as_array().into_iter().flatten().filter_map(Value::as_str) {
                    attach(&mut attached, group, &vm.provider_id);
                }
                sink.push(vm);
            }
        }
    })
    .await;

    let call = api("DescribeNetworkInterfaces", region);
    paged(ctx, sink, &call, &[("MaxResults", PAGE.into())], "NextToken", &["nextToken"], |page, _| {
        for eni in page.list(&["networkInterfaceSet"], "item") {
            let owner = eni.opt(&["attachment", "instanceId"]).or(eni.opt(&["networkInterfaceId"])).map(clean).unwrap_or_default();
            for group in eni.list(&["groupSet"], "item") {
                attach(&mut attached, group.text_at(&["groupId"]), &owner);
            }
        }
    })
    .await;

    let call = api("DescribeSecurityGroups", region);
    paged(ctx, sink, &call, &[("MaxResults", PAGE.into())], "NextToken", &["nextToken"], |page, sink| {
        for item in page.list(&["securityGroupInfo"], "item") {
            sink.push(security_group(item, region, &attached));
        }
    })
    .await;

    let call = api("DescribeVolumes", region);
    paged(ctx, sink, &call, &[("MaxResults", PAGE.into())], "NextToken", &["nextToken"], |page, sink| {
        for item in page.list(&["volumeSet"], "item") {
            sink.push(volume(item, region));
        }
    })
    .await;

    snapshots(ctx, region, sink).await;

    let call = api("DescribeAddresses", region);
    match ctx.query(&call, &[]).await {
        Ok(page) => {
            for item in page.list(&["addressesSet"], "item") {
                sink.push(address(item, region));
            }
        }
        Err(error) => sink.deny(call.name(), error),
    }
}

fn attach(attached: &mut HashMap<String, Vec<String>>, group: &str, owner: &str) {
    let (group, owner) = (clean(group), clean(owner));
    if group.is_empty() || owner.is_empty() {
        return;
    }
    let owners = attached.entry(group).or_default();
    if !owners.contains(&owner) && owners.len() < 64 {
        owners.push(owner);
    }
}

/// An instance → `vm`.
pub fn instance(item: &Node, region: &str) -> crate::cloud::model::Resource {
    let enis: Vec<&Node> = item.list(&["networkInterfaceSet"], "item").collect();
    let mut public: Vec<&str> = vec![item.text_at(&["ipAddress"]), item.text_at(&["ipv6Address"])];
    let mut private: Vec<&str> = vec![item.text_at(&["privateIpAddress"])];
    let mut groups: Vec<&str> = item.list(&["groupSet"], "item").map(|g| g.text_at(&["groupId"])).collect();
    for eni in &enis {
        public.push(eni.text_at(&["association", "publicIp"]));
        private.push(eni.text_at(&["privateIpAddress"]));
        for address in eni.list(&["privateIpAddressesSet"], "item") {
            private.push(address.text_at(&["privateIpAddress"]));
            public.push(address.text_at(&["association", "publicIp"]));
        }
        public.extend(eni.list(&["ipv6AddressesSet"], "item").map(|a| a.text_at(&["ipv6Address"])));
        groups.extend(eni.list(&["groupSet"], "item").map(|g| g.text_at(&["groupId"])));
    }
    let os = item.opt(&["platformDetails"]).or(item.opt(&["platform"])).unwrap_or("");
    let id = item.text_at(&["instanceId"]);
    resource(
        "vm",
        id,
        region,
        tag_name(item),
        json!({
            "state": clean(item.text_at(&["instanceState", "name"])),
            "instance_type": clean(item.text_at(&["instanceType"])),
            "image": clean(item.text_at(&["imageId"])),
            "os": clean(os),
            "public_ips": unique(public),
            "private_ips": unique(private),
            "hostname": clean(item.text_at(&["privateDnsName"])),
            "firewall_ids": unique(groups),
        }),
    )
}

/// One permission of a security group → a firewall rule.
pub fn permission(p: &Node, direction: &str) -> Value {
    let raw = p.text_at(&["ipProtocol"]).to_ascii_lowercase();
    let protocol = match raw.as_str() {
        "-1" | "all" => "all".to_string(),
        "tcp" | "6" => "tcp".to_string(),
        "udp" | "17" => "udp".to_string(),
        "icmp" | "1" | "icmpv6" | "58" => "icmp".to_string(),
        other => clean(other),
    };
    let port = |name: &str| p.int_at(&[name]).filter(|n| (0..=65535).contains(n));
    let (from, to) = match protocol.as_str() {
        "all" => (Some(0), Some(65535)),
        "tcp" | "udp" => (Some(port("fromPort").unwrap_or(0)), Some(port("toPort").unwrap_or(65535))),
        _ => (None, None),
    };
    let sources = unique(
        p.list(&["ipRanges"], "item")
            .map(|r| r.text_at(&["cidrIp"]))
            .chain(p.list(&["ipv6Ranges"], "item").map(|r| r.text_at(&["cidrIpv6"])))
            .chain(p.list(&["prefixListIds"], "item").map(|r| r.text_at(&["prefixListId"])))
            .chain(p.list(&["groups"], "item").map(|r| r.text_at(&["groupId"]))),
    );
    json!({"direction": direction, "protocol": protocol, "port_from": from, "port_to": to, "sources": sources})
}

/// A security group → `firewall` (inbound and outbound rules, what it is attached to).
pub fn security_group(item: &Node, region: &str, attached: &HashMap<String, Vec<String>>) -> crate::cloud::model::Resource {
    let id = clean(item.text_at(&["groupId"]));
    let rules: Vec<Value> = item
        .list(&["ipPermissions"], "item")
        .map(|p| permission(p, "in"))
        .chain(item.list(&["ipPermissionsEgress"], "item").map(|p| permission(p, "out")))
        .take(512)
        .collect();
    let attached_to = attached.get(&id).cloned().unwrap_or_default();
    resource("firewall", &id, region, item.text_at(&["groupName"]), json!({"rules": rules, "attached_to": attached_to}))
}

/// A volume → `disk`.
pub fn volume(item: &Node, region: &str) -> crate::cloud::model::Resource {
    let attached = item.list(&["attachmentSet"], "item").find_map(|a| a.opt(&["instanceId"])).map(clean);
    resource(
        "disk",
        item.text_at(&["volumeId"]),
        region,
        tag_name(item),
        json!({"encrypted": item.bool_at(&["encrypted"]), "attached_to": attached, "size_gb": item.int_at(&["size"])}),
    )
}

/// An Elastic IP → `public_ip`.
pub fn address(item: &Node, region: &str) -> crate::cloud::model::Resource {
    let ip = item.text_at(&["publicIp"]);
    let id = item.opt(&["allocationId"]).unwrap_or(ip);
    let attached = item.opt(&["instanceId"]).or(item.opt(&["networkInterfaceId"])).map(clean);
    resource("public_ip", id, region, ip, json!({"ip": clean(ip), "attached_to": attached}))
}

/// Own snapshots, each with its `createVolumePermission` (group `all` = public).
async fn snapshots(ctx: &Ctx<'_>, region: &str, sink: &mut Sink) {
    // (id, name, encrypted), at most what still fits under the cap
    let mut found: Vec<(String, String, Option<bool>)> = Vec::new();
    let call = api("DescribeSnapshots", region);
    let params = [("Owner.1", "self".to_string()), ("MaxResults", PAGE.to_string())];
    paged(ctx, sink, &call, &params, "NextToken", &["nextToken"], |page, sink| {
        for item in page.list(&["snapshotSet"], "item") {
            if found.len() < sink.room() {
                found.push((clean(item.text_at(&["snapshotId"])), clean(tag_name(item)), item.bool_at(&["encrypted"])));
            }
        }
    })
    .await;
    let call = api("DescribeSnapshotAttribute", region);
    let mut readable = true;
    for (id, name, encrypted) in found {
        let public = if readable {
            let params = [("Attribute", "createVolumePermission".to_string()), ("SnapshotId", id.clone())];
            match ctx.query(&call, &params).await {
                Ok(root) => Some(snapshot_public(&root)),
                Err(error) => {
                    sink.deny(call.name(), error);
                    // one refusal is enough: the same permission is missing for the others
                    readable = !matches!(error, CollectError::PermissionDenied | CollectError::AuthFailed | CollectError::RateLimited);
                    None
                }
            }
        } else {
            None
        };
        sink.push(resource("snapshot", &id, region, &name, json!({"encrypted": encrypted, "public": public})));
    }
}

pub fn snapshot_public(root: &Node) -> bool {
    root.list(&["createVolumePermission"], "item").any(|p| p.text_at(&["group"]) == "all")
}

#[cfg(test)]
mod tests {
    use super::super::xml::parse;
    use super::*;

    #[test]
    fn protocol_all_and_ipv6_sources() {
        let xml = br#"<item><ipProtocol>-1</ipProtocol><ipRanges/><ipv6Ranges><item><cidrIpv6>::/0</cidrIpv6></item></ipv6Ranges></item>"#;
        let rule = permission(&parse(xml).unwrap(), "in");
        assert_eq!(rule, json!({"direction": "in", "protocol": "all", "port_from": 0, "port_to": 65535, "sources": ["::/0"]}));
        let xml = br#"<item><ipProtocol>icmp</ipProtocol><fromPort>-1</fromPort><toPort>-1</toPort><ipRanges><item><cidrIp>10.0.0.0/8</cidrIp></item></ipRanges></item>"#;
        let rule = permission(&parse(xml).unwrap(), "out");
        assert_eq!(rule["protocol"], "icmp");
        assert_eq!(rule["port_from"], Value::Null);
    }

    #[test]
    fn regions_skip_not_opted_in() {
        let xml = br#"<DescribeRegionsResponse><regionInfo>
            <item><regionName>eu-west-1</regionName><optInStatus>opt-in-not-required</optInStatus></item>
            <item><regionName>af-south-1</regionName><optInStatus>not-opted-in</optInStatus></item>
            <item><regionName>eu-south-1</regionName><optInStatus>opted-in</optInStatus></item>
            <item><regionName>evil.example/x</regionName></item>
        </regionInfo></DescribeRegionsResponse>"#;
        assert_eq!(parse_regions(&parse(xml).unwrap()), vec!["eu-west-1", "eu-south-1"]);
    }
}
