// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! On-disk queue of results waiting to be sent: one JSON file per message, oldest first. Survives
//! reboots and network loss; bounded by file count and bytes (the oldest messages are dropped
//! first, and the drop is counted so the next heartbeat can report it).

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const QUEUE_DIR: &str = "queue";
const EXT: &str = "msg";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Message {
    /// One of `protocol::ROUTES`.
    pub route: String,
    pub body: serde_json::Value,
}

/// What happened to one send attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sent {
    /// 2xx: delivered, removed from the queue.
    Delivered,
    /// The server refused this message for good (400/404/413/422): dropped.
    Rejected,
    /// Network down (no answer): keep it and stop the whole flush for now.
    RetryLater,
    /// The server answered 429/5xx (busy, or this feature switched off there, e.g. log collection):
    /// keep it, hold back the rest of its route, and go on with the other routes. One refused
    /// route must not block inventory, status and posture behind it.
    Busy,
    /// 401/403: token wrong or revoked: keep everything and stop.
    Unauthorized,
}

pub struct Queue {
    dir: PathBuf,
    max_files: usize,
    max_bytes: u64,
    /// Messages dropped because the queue was full (since start).
    pub dropped: u64,
}

impl Queue {
    pub fn open(base: &Path, max_files: usize, max_bytes: u64) -> Result<Queue, String> {
        let dir = base.join(QUEUE_DIR);
        std::fs::create_dir_all(&dir).map_err(|e| format!("{} not created: {e}", dir.display()))?;
        Ok(Queue { dir, max_files: max_files.max(1), max_bytes: max_bytes.max(1024), dropped: 0 })
    }

    /// Queued files, oldest first (names are zero-padded sequence numbers).
    fn files(&self) -> Vec<(PathBuf, u64)> {
        let mut files: Vec<(PathBuf, u64)> = std::fs::read_dir(&self.dir)
            .map(|entries| {
                entries
                    .flatten()
                    .filter(|e| e.path().extension().is_some_and(|x| x == EXT))
                    .map(|e| (e.path(), e.metadata().map(|m| m.len()).unwrap_or(0)))
                    .collect()
            })
            .unwrap_or_default();
        files.sort();
        files
    }

    pub fn len(&self) -> usize {
        self.files().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn next_name(&self, files: &[(PathBuf, u64)]) -> PathBuf {
        let last = files
            .last()
            .and_then(|(p, _)| p.file_stem().and_then(|s| s.to_str()).and_then(|s| s.parse::<u64>().ok()))
            .unwrap_or(0);
        self.dir.join(format!("{:020}.{EXT}", last + 1))
    }

    /// Adds a message; drops the oldest ones while the limits would be exceeded.
    pub fn push(&mut self, message: &Message) -> Result<(), String> {
        let bytes = serde_json::to_vec(message).map_err(|e| e.to_string())?;
        if bytes.len() as u64 > self.max_bytes {
            self.dropped += 1;
            return Err("message larger than the whole queue".into());
        }
        let mut files = self.files();
        let mut total: u64 = files.iter().map(|(_, n)| n).sum();
        while !files.is_empty() && (files.len() + 1 > self.max_files || total + bytes.len() as u64 > self.max_bytes) {
            let (oldest, size) = files.remove(0);
            if std::fs::remove_file(&oldest).is_ok() {
                self.dropped += 1;
                total -= size;
            }
        }
        let path = self.next_name(&self.files());
        crate::config::write_private(&path, &bytes)
    }

    /// Sends the oldest messages with `send` until the queue is empty or a send must wait.
    /// Order is kept per route: after a `Busy` answer the later messages of that route wait.
    /// Returns how many were delivered and the outcome that stopped or held back the flush (if any).
    pub fn flush(&mut self, mut send: impl FnMut(&Message) -> Sent) -> (usize, Option<Sent>) {
        let mut delivered = 0;
        let mut held: Vec<String> = Vec::new();
        for (path, _) in self.files() {
            let message = match std::fs::read(&path).ok().and_then(|b| serde_json::from_slice::<Message>(&b).ok()) {
                Some(m) => m,
                None => {
                    // unreadable (cut by a power loss): nothing to resend
                    let _ = std::fs::remove_file(&path);
                    continue;
                }
            };
            if held.contains(&message.route) {
                continue;
            }
            match send(&message) {
                Sent::Busy => held.push(message.route),
                Sent::Delivered => {
                    delivered += 1;
                    let _ = std::fs::remove_file(&path);
                }
                Sent::Rejected => {
                    let _ = std::fs::remove_file(&path);
                }
                stop @ (Sent::RetryLater | Sent::Unauthorized) => return (delivered, Some(stop)),
            }
        }
        (delivered, if held.is_empty() { None } else { Some(Sent::Busy) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("omnia-agent-queue-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn msg(n: u64) -> Message {
        Message { route: "/api/endpoint/scan-results".into(), body: json!({ "n": n }) }
    }

    #[test]
    fn messages_wait_through_network_loss_and_go_in_order() {
        let dir = temp("order");
        let mut q = Queue::open(&dir, 100, 1 << 20).unwrap();
        for n in 1..=5 {
            q.push(&msg(n)).unwrap();
        }
        // network down after two messages
        let mut seen = Vec::new();
        let (sent, stop) = q.flush(|m| {
            if seen.len() == 2 {
                return Sent::RetryLater;
            }
            seen.push(m.body["n"].as_u64().unwrap());
            Sent::Delivered
        });
        assert_eq!((sent, stop), (2, Some(Sent::RetryLater)));
        assert_eq!(seen, vec![1, 2]);
        // a restart reopens the same queue: the rest is still there
        let mut q = Queue::open(&dir, 100, 1 << 20).unwrap();
        assert_eq!(q.len(), 3);
        let mut rest = Vec::new();
        assert_eq!(q.flush(|m| { rest.push(m.body["n"].as_u64().unwrap()); Sent::Delivered }), (3, None));
        assert_eq!(rest, vec![3, 4, 5]);
        assert!(q.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_busy_route_holds_back_only_its_own_messages() {
        let dir = temp("busy");
        let mut q = Queue::open(&dir, 100, 1 << 20).unwrap();
        let fim = |n: u64| Message { route: "/api/endpoint/fim".into(), body: json!({ "n": n }) };
        q.push(&fim(1)).unwrap();
        q.push(&msg(2)).unwrap();
        q.push(&fim(3)).unwrap();
        q.push(&msg(4)).unwrap();
        // log collection is off on the server: FIM answers 503, the rest still goes
        let mut seen = Vec::new();
        let (sent, stop) = q.flush(|m| {
            seen.push(m.body["n"].as_u64().unwrap());
            if m.route == "/api/endpoint/fim" { Sent::Busy } else { Sent::Delivered }
        });
        assert_eq!((sent, stop), (2, Some(Sent::Busy)));
        assert_eq!(seen, vec![1, 2, 4], "the second FIM message waits behind the first");
        assert_eq!(q.len(), 2);
        let mut rest = Vec::new();
        assert_eq!(q.flush(|m| { rest.push(m.body["n"].as_u64().unwrap()); Sent::Delivered }), (2, None));
        assert_eq!(rest, vec![1, 3]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_full_queue_drops_the_oldest_and_counts_it() {
        let dir = temp("cap");
        let mut q = Queue::open(&dir, 3, 1 << 20).unwrap();
        for n in 1..=5 {
            q.push(&msg(n)).unwrap();
        }
        assert_eq!(q.len(), 3);
        assert_eq!(q.dropped, 2);
        let mut kept = Vec::new();
        q.flush(|m| { kept.push(m.body["n"].as_u64().unwrap()); Sent::Delivered });
        assert_eq!(kept, vec![3, 4, 5]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unauthorized_keeps_everything_and_rejected_drops_one() {
        let dir = temp("auth");
        let mut q = Queue::open(&dir, 10, 1 << 20).unwrap();
        q.push(&msg(1)).unwrap();
        q.push(&msg(2)).unwrap();
        assert_eq!(q.flush(|_| Sent::Unauthorized), (0, Some(Sent::Unauthorized)));
        assert_eq!(q.len(), 2);
        assert_eq!(q.flush(|m| if m.body["n"] == 1 { Sent::Rejected } else { Sent::Delivered }), (1, None));
        assert!(q.is_empty());
        std::fs::write(dir.join(QUEUE_DIR).join(format!("{:020}.msg", 99)), b"{cut").unwrap();
        assert_eq!(q.flush(|_| Sent::Delivered), (0, None), "a damaged file is removed, not sent");
        assert!(q.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
