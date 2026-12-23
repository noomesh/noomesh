// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! A bus for one test: enough of the NATS protocol for one client to
//! subscribe and send requests. It records every request and gives each the
//! same answer, or none, so a test can see what a handler sends to a node.

use std::collections::HashMap;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

/// The greeting a test bus on `port` opens with.
pub(crate) fn info_line(port: u16) -> String {
    let info = json!({
        "server_id": "test", "server_name": "test", "version": "2.10.0", "go": "go1.22",
        "host": "127.0.0.1", "port": port, "proto": 1, "headers": true,
        "max_payload": 1_048_576, "client_id": 1, "auth_required": false, "tls_required": false,
    });
    format!("INFO {info}\r\n")
}

/// A request as it was sent: its subject and its JSON body.
pub(crate) type Sent = (String, Value);

pub(crate) struct TestBus {
    pub(crate) client: async_nats::Client,
    requests: mpsc::UnboundedReceiver<Sent>,
}

impl TestBus {
    /// `reply` answers every request; with `None` nothing answers.
    pub(crate) async fn start(reply: Option<&'static str>) -> Self {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("address");
        let (seen, requests) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("the client connects");
            serve(socket, info_line(addr.port()), reply, seen).await;
        });
        let client = async_nats::connect(format!("nats://{addr}")).await.expect("connect to the test bus");
        Self { client, requests }
    }

    /// The next request; panics when none comes.
    pub(crate) async fn request(&mut self) -> Sent {
        tokio::time::timeout(Duration::from_secs(10), self.requests.recv()).await.expect("a request was sent").expect("the bus is up")
    }

    /// Nothing was sent beyond the requests already read.
    pub(crate) fn is_quiet(&mut self) -> bool {
        self.requests.try_recv().is_err()
    }
}

async fn serve(socket: TcpStream, info: String, reply: Option<&'static str>, seen: mpsc::UnboundedSender<Sent>) {
    let (read, mut write) = socket.into_split();
    let mut read = BufReader::new(read);
    if write.write_all(info.as_bytes()).await.is_err() {
        return;
    }
    let mut inboxes: HashMap<String, String> = HashMap::new();
    let mut line = String::new();
    loop {
        line.clear();
        if !matches!(read.read_line(&mut line).await, Ok(n) if n > 0) {
            return;
        }
        let words: Vec<&str> = line.split_whitespace().collect();
        let answer = match words.as_slice() {
            ["PING"] => "PONG\r\n".to_string(),
            ["SUB", subject, sid] => {
                inboxes.insert((*subject).to_string(), (*sid).to_string());
                continue;
            }
            ["PUB", subject, inbox, len] => {
                let len: usize = len.parse().expect("a payload length");
                let mut body = vec![0u8; len + 2];
                if read.read_exact(&mut body).await.is_err() {
                    return;
                }
                let _ = seen.send(((*subject).to_string(), serde_json::from_slice(&body[..len]).expect("a JSON body")));
                let (Some(reply), Some(sid)) = (reply, inboxes.get(*inbox)) else { continue };
                format!("MSG {inbox} {sid} {}\r\n{reply}\r\n", reply.len())
            }
            // CONNECT and UNSUB need no answer.
            _ => continue,
        };
        if write.write_all(answer.as_bytes()).await.is_err() {
            return;
        }
    }
}
