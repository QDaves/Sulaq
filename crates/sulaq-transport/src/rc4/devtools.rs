use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::{self, Message, WebSocket};

const SWITCH: &str = "--remote-debugging-port=";
const STEP: Duration = Duration::from_secs(8);
const BUDGET: Duration = Duration::from_secs(20);
const LARGEST_LISTING: usize = 4 * 1024 * 1024;
const GROUP: &str = "sulaq";
const HOLDERS: &[&str] = &["Array.prototype", "Object.getPrototypeOf(Uint8Array.prototype)"];
const INSPECTABLE: &[&str] = &["page", "webview", "iframe", "worker", "shared_worker", "service_worker"];
const PICK: &str = "function(){const found=[];for(const list of this){let size;try{size=list.length}catch(error){continue}if(size!==256)continue;const seen=new Uint8Array(256);let valid=true;for(let index=0;index<256;index++){const value=list[index];if(!Number.isInteger(value)||value<0||value>255||seen[value]){valid=false;break}seen[value]=1}if(valid)found.push(Array.from(list))}return found}";

pub fn port_of(arguments: &[String]) -> Option<u16> {
    arguments
        .iter()
        .find_map(|argument| argument.strip_prefix(SWITCH)?.parse::<u16>().ok())
        .filter(|&port| port != 0)
}

pub fn tables(port: u16) -> Vec<[u8; 256]> {
    let deadline = Instant::now() + BUDGET;
    let mut found = Vec::new();
    for address in listing(port).map(|body| debugger_addresses(&body)).unwrap_or_default() {
        if Instant::now() >= deadline {
            break;
        }
        if let Some(mut session) = Session::open(port, &address, deadline) {
            found.extend(session.tables());
        }
    }
    found
}

struct Session {
    socket: WebSocket<TcpStream>,
    calls: u64,
    deadline: Instant,
    contexts: Vec<Value>,
}

impl Session {
    fn open(port: u16, address: &str, deadline: Instant) -> Option<Self> {
        let (socket, _) = tungstenite::client(address, connect(port)?).ok()?;
        Some(Self { socket, calls: 0, deadline, contexts: Vec::new() })
    }

    fn tables(&mut self) -> Vec<[u8; 256]> {
        let _ = self.call("Runtime.enable", json!({}));
        let mut contexts = std::mem::take(&mut self.contexts);
        if contexts.is_empty() {
            contexts.push(Value::Null);
        }
        let mut found = Vec::new();
        for context in &contexts {
            for holder in HOLDERS {
                found.extend(self.held_by(holder, context).unwrap_or_default());
            }
        }
        let _ = self.call("Runtime.releaseObjectGroup", json!({ "objectGroup": GROUP }));
        let _ = self.socket.close(None);
        found
    }

    fn held_by(&mut self, holder: &str, context: &Value) -> Option<Vec<[u8; 256]>> {
        let mut scope = json!({ "expression": holder, "objectGroup": GROUP });
        if !context.is_null() {
            scope["contextId"] = context.clone();
        }
        let prototype = self.call("Runtime.evaluate", scope)?;
        let instances = self.call(
            "Runtime.queryObjects",
            json!({ "prototypeObjectId": prototype["result"]["objectId"], "objectGroup": GROUP }),
        )?;
        let picked = self.call(
            "Runtime.callFunctionOn",
            json!({ "objectId": instances["objects"]["objectId"], "functionDeclaration": PICK, "returnByValue": true, "objectGroup": GROUP }),
        )?;
        Some(tables_in(&picked["result"]["value"]))
    }

    fn call(&mut self, method: &str, params: Value) -> Option<Value> {
        self.calls += 1;
        let id = self.calls;
        let request = json!({ "id": id, "method": method, "params": params });
        self.socket.send(Message::text(request.to_string())).ok()?;
        while Instant::now() < self.deadline {
            let Message::Text(text) = self.socket.read().ok()? else {
                continue;
            };
            let reply: Value = serde_json::from_str(text.as_str()).ok()?;
            if reply["id"] == id {
                return reply.get("result").cloned();
            }
            if reply["method"] == "Runtime.executionContextCreated" {
                self.contexts.push(reply["params"]["context"]["id"].clone());
            }
        }
        None
    }
}

fn connect(port: u16) -> Option<TcpStream> {
    let stream = TcpStream::connect_timeout(&SocketAddr::from((Ipv4Addr::LOCALHOST, port)), STEP).ok()?;
    stream.set_read_timeout(Some(STEP)).ok()?;
    stream.set_write_timeout(Some(STEP)).ok()?;
    Some(stream)
}

fn listing(port: u16) -> Option<String> {
    let mut stream = connect(port)?;
    let request = format!("GET /json/list HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).ok()?;
    let mut answer = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        if let Some(body) = body_of(&answer) {
            return Some(body);
        }
        let read = stream.read(&mut chunk).ok()?;
        if read == 0 || answer.len() + read > LARGEST_LISTING {
            return None;
        }
        answer.extend_from_slice(&chunk[..read]);
    }
}

fn body_of(answer: &[u8]) -> Option<String> {
    let split = answer.windows(4).position(|window| window == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&answer[..split]).ok()?;
    if !head.lines().next()?.contains(" 200") {
        return None;
    }
    let length: usize = head.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("content-length").then(|| value.trim().parse().ok()).flatten()
    })?;
    let body = answer.get(split + 4..split + 4 + length)?;
    String::from_utf8(body.to_vec()).ok()
}

fn debugger_addresses(body: &str) -> Vec<String> {
    let mut targets: Vec<(usize, String)> = serde_json::from_str::<Vec<Value>>(body)
        .unwrap_or_default()
        .iter()
        .filter_map(|target| {
            let rank = INSPECTABLE.iter().position(|kind| target["type"] == *kind)?;
            let address = target["webSocketDebuggerUrl"].as_str().filter(|address| address.starts_with("ws://"))?;
            Some((rank, address.to_owned()))
        })
        .collect();
    targets.sort_by_key(|(rank, _)| *rank);
    targets.into_iter().map(|(_, address)| address).collect()
}

fn tables_in(value: &Value) -> Vec<[u8; 256]> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|list| {
            let entries = list.as_array().filter(|entries| entries.len() == 256)?;
            let mut table = [0u8; 256];
            for (slot, entry) in table.iter_mut().zip(entries) {
                *slot = u8::try_from(entry.as_u64()?).ok()?;
            }
            Some(table)
        })
        .collect()
}
