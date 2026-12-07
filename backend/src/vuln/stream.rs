// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Streamed reading of a large JSON document: `{"...": ..., "<field>": [item, item, ...]}`.
//! Only one item is in memory at a time; every other top-level value is skipped without being
//! kept (`IgnoredAny`). Used for the NVD feeds (hundreds of MB once unpacked) and the KEV list.

use serde::de::{self, DeserializeOwned, DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};
use std::fmt;
use std::io::Read;
use std::marker::PhantomData;

struct ItemsSeed<'f, T, F> {
    each: &'f mut F,
    count: &'f mut usize,
    _item: PhantomData<T>,
}

impl<'de, T, F> DeserializeSeed<'de> for ItemsSeed<'_, T, F>
where
    T: DeserializeOwned,
    F: FnMut(T) -> Result<(), String>,
{
    type Value = ();
    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de, T, F> Visitor<'de> for ItemsSeed<'_, T, F>
where
    T: DeserializeOwned,
    F: FnMut(T) -> Result<(), String>,
{
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("an array")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while let Some(item) = seq.next_element::<T>()? {
            *self.count += 1;
            (self.each)(item).map_err(de::Error::custom)?;
        }
        Ok(())
    }
}

struct Document<'f, T, F> {
    field: &'f str,
    each: &'f mut F,
    count: &'f mut usize,
    found: &'f mut bool,
    _item: PhantomData<T>,
}

impl<'de, T, F> Visitor<'de> for Document<'_, T, F>
where
    T: DeserializeOwned,
    F: FnMut(T) -> Result<(), String>,
{
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a JSON object")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while let Some(key) = map.next_key::<String>()? {
            if key == self.field && !*self.found {
                *self.found = true;
                map.next_value_seed(ItemsSeed { each: &mut *self.each, count: &mut *self.count, _item: PhantomData::<T> })?;
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(())
    }
}

/// Calls `each` for every item of the array `field` of the top-level object read from `reader`.
/// Returns how many items were read. An error from `each` stops the reading and is returned.
/// A document without the field is an error (a changed format or an error page).
pub fn for_each_item<R, T, F>(reader: R, field: &str, mut each: F) -> Result<usize, String>
where
    R: Read,
    T: DeserializeOwned,
    F: FnMut(T) -> Result<(), String>,
{
    let mut count = 0;
    let mut found = false;
    let mut de = serde_json::Deserializer::from_reader(reader);
    de::Deserializer::deserialize_map(
        &mut de,
        Document { field, each: &mut each, count: &mut count, found: &mut found, _item: PhantomData::<T> },
    )
    .map_err(|e| e.to_string())?;
    de.end().map_err(|e| e.to_string())?;
    if !found {
        return Err(format!("no \"{field}\" list in the document"));
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(serde::Deserialize)]
    struct Item {
        id: u32,
    }

    #[test]
    fn reads_items_one_by_one_and_skips_the_rest() {
        let doc = br#"{"title": "x", "meta": {"a": [1, 2, {"b": null}]}, "items": [{"id": 1, "extra": [1]}, {"id": 2}], "tail": 3}"#;
        let mut seen = Vec::new();
        let n = for_each_item(&doc[..], "items", |i: Item| {
            seen.push(i.id);
            Ok(())
        })
        .unwrap();
        assert_eq!((n, seen), (2, vec![1, 2]));
    }

    #[test]
    fn refuses_html_truncated_and_missing_lists() {
        let ok = |_: Item| Ok(());
        assert!(for_each_item(&b"<html>error</html>"[..], "items", ok).is_err());
        assert!(for_each_item(&br#"{"items": [{"id": 1}, {"id""#[..], "items", ok).is_err());
        assert!(for_each_item(&br#"{"other": []}"#[..], "items", ok).is_err());
        assert!(for_each_item(&br#"{"items": []} trailing"#[..], "items", ok).is_err());
    }

    #[test]
    fn a_callback_error_stops_the_reading() {
        let mut calls = 0;
        let out = for_each_item(&br#"{"items": [{"id": 1}, {"id": 2}]}"#[..], "items", |_: Item| {
            calls += 1;
            Err("cap reached".to_string())
        });
        assert!(out.unwrap_err().contains("cap reached"));
        assert_eq!(calls, 1);
    }
}
