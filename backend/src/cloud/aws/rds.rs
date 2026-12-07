// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! RDS (Query API, version 2014-10-31): DB instances → `database` (publicly accessible, storage
//! encrypted). AWS has no authorized-network list: exposure goes through the security groups.

use super::request::{Api, Ctx};
use super::xml::Node;
use super::{paged, resource, Sink};
use crate::cloud::model::{clean, Resource};
use serde_json::json;

const VERSION: &str = "2014-10-31";
const PAGE: &str = "100";

pub fn instance(item: &Node, region: &str) -> Resource {
    let name = item.text_at(&["DBInstanceIdentifier"]);
    let id = item.opt(&["DBInstanceArn"]).unwrap_or(name);
    resource(
        "database",
        id,
        region,
        name,
        json!({
            "engine": clean(item.text_at(&["Engine"])),
            "public": item.bool_at(&["PubliclyAccessible"]),
            "encrypted": item.bool_at(&["StorageEncrypted"]),
            "authorized_networks": [],
        }),
    )
}

pub async fn collect_region(ctx: &Ctx<'_>, region: &str, sink: &mut Sink) {
    let call = Api { service: "rds", version: VERSION, action: "DescribeDBInstances", region };
    let marker = ["DescribeDBInstancesResult", "Marker"];
    paged(ctx, sink, &call, &[("MaxRecords", PAGE.into())], "Marker", &marker, |page, sink| {
        for item in page.list(&["DescribeDBInstancesResult", "DBInstances"], "DBInstance") {
            sink.push(instance(item, region));
        }
    })
    .await;
}
