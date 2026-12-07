//! Saturation: can a well-behaved client still get in when attackers hold
//! every connection slot? (deadhop/relay#8)
//!
//! `sockets` attacking connections are spread over `addresses` addresses
//! (each its own /24, so only the per-address limits apply). Each one
//! reconnects whenever the relay closes it or turns it away, and answers
//! pings, so it holds its slot for as long as the relay lets it. In
//! `engaged` mode each also authenticates as a fresh key and subscribes, as a
//! smarter attacker would (it costs one frame each).
//!
//! Before the attack starts, an incumbent cohort connects: 8 engaged clients
//! sharing one address and 8 engaged clients each on its own address. They
//! stay connected (answering pings) and the run reports how many are still
//! connected at the end, and why the relay closed the others.
//!
//! After `warmup` seconds (past the relay's 10 s eviction age), `probes`
//! clients, one a second, each from its own address, try what a customer
//! does: connect, authenticate, subscribe, send a request to the whitelisted
//! service and wait up to 10 s for its reply.
//!
//! usage: deadhop-relay-bench saturate <relay> <out.json> <sockets> <addresses> [quiet|engaged] [probes] [warmup secs]
//! The relay's MAX_CONNECTIONS comes from BENCH_MAX_CONNECTIONS (512 here);
//! BENCH_HOLD_SECS keeps the relay up at the end, for a look at its pages.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use nostr::prelude::*;
use serde_json::{json, Value};
use tokio::net::TcpStream;
use tokio_tungstenite::client_async;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message;

use crate::{authenticate, connect, free_port, reqwest_stats, rss_kib, service, start_relay, text, Counters, Ws};

#[derive(Default)]
struct Attack {
    held: AtomicU64,
    connects: AtomicU64,
    turned_away: AtomicU64,
    closed_by_relay: AtomicU64,
}

/// A cohort of legitimate clients connected before the attack.
#[derive(Default)]
struct Incumbents {
    connected: AtomicU64,
    still_connected: AtomicU64,
    close_reasons: Mutex<BTreeMap<String, u64>>,
}

impl Incumbents {
    fn report(&self) -> Value {
        json!({
            "connected": self.connected.load(Relaxed),
            "still_connected_at_end": self.still_connected.load(Relaxed),
            "close_reasons": *self.close_reasons.lock().unwrap(),
        })
    }
}

/// One engaged incumbent: connect, authenticate as a fresh key, subscribe,
/// then keep reading (answering pings) in a task until the relay closes it.
async fn incumbent(port: u16, ip: String, cohort: Arc<Incumbents>, stop: Arc<AtomicBool>) {
    let Some(mut ws) = connect(port, &ip).await else {
        return;
    };
    let keys = Keys::generate();
    authenticate(&mut ws, port, &keys).await;
    let _ = ws
        .send(text(json!(["REQ", "me", {"#p": [keys.public_key().to_hex()]}])))
        .await;
    cohort.connected.fetch_add(1, Relaxed);
    cohort.still_connected.fetch_add(1, Relaxed);
    tokio::spawn(async move {
        let reason = loop {
            match ws.next().await {
                Some(Ok(Message::Close(f))) => {
                    let why = f.map(|f| f.reason.to_string()).unwrap_or_default();
                    break if why.is_empty() {
                        "close frame, no reason".to_string()
                    } else {
                        why
                    };
                }
                Some(Ok(_)) => {}
                Some(Err(e)) => break format!("error: {e}"),
                None => break "ended without a close frame".to_string(),
            }
        };
        if stop.load(Relaxed) {
            return;
        }
        cohort.still_connected.fetch_sub(1, Relaxed);
        *cohort.close_reasons.lock().unwrap().entry(reason).or_insert(0) += 1;
    });
}

/// One WebSocket handshake from `ip`, no retries: the socket, or the error.
async fn once(port: u16, ip: &str) -> Result<Ws, String> {
    let mut req = format!("ws://127.0.0.1:{port}/")
        .into_client_request()
        .map_err(|e| e.to_string())?;
    req.headers_mut()
        .insert("X-Forwarded-For", ip.parse().map_err(|_| "ip")?);
    let tcp = TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|e| e.to_string())?;
    let r = tokio::time::timeout(Duration::from_secs(10), client_async(req, tcp)).await;
    match r {
        Ok(Ok((ws, _))) => Ok(ws),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("handshake timed out".into()),
    }
}

/// One attacking connection slot, held for as long as the relay allows.
async fn attacker(port: u16, ip: String, engaged: bool, a: Arc<Attack>, stop: Arc<AtomicBool>) {
    while !stop.load(Relaxed) {
        let mut ws = match once(port, &ip).await {
            Ok(ws) => ws,
            Err(_) => {
                a.turned_away.fetch_add(1, Relaxed);
                tokio::time::sleep(Duration::from_millis(250)).await;
                continue;
            }
        };
        a.connects.fetch_add(1, Relaxed);
        if engaged {
            let keys = Keys::generate();
            authenticate(&mut ws, port, &keys).await;
            let _ = ws
                .send(text(json!(["REQ", "me", {"#p": [keys.public_key().to_hex()]}])))
                .await;
        }
        a.held.fetch_add(1, Relaxed);
        // Reading answers pings; it ends when the relay closes the socket.
        loop {
            match tokio::time::timeout(Duration::from_millis(500), ws.next()).await {
                Ok(Some(Ok(_))) => {}
                Ok(_) => break,
                Err(_) if stop.load(Relaxed) => break,
                Err(_) => {}
            }
        }
        a.held.fetch_sub(1, Relaxed);
        if !stop.load(Relaxed) {
            a.closed_by_relay.fetch_add(1, Relaxed);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// What happened to one probe client.
async fn probe(port: u16, ip: String, svc: PublicKey) -> Value {
    let t0 = Instant::now();
    let mut ws = match once(port, &ip).await {
        Ok(ws) => ws,
        Err(e) => {
            let why = if e.contains("503") {
                "turned away (503)"
            } else {
                "could not connect"
            };
            return json!({"outcome": why, "error": e});
        }
    };
    let keys = Keys::generate();
    authenticate(&mut ws, port, &keys).await;
    let connect_ms = t0.elapsed().as_secs_f64() * 1000.0;
    ws.send(text(json!(["REQ", "me", {"#p": [keys.public_key().to_hex()]}])))
        .await
        .ok();
    let req = EventBuilder::new(Kind::Custom(25910), "{\"method\":\"tools/list\"}")
        .tag(Tag::public_key(svc))
        .sign_with_keys(&keys)
        .unwrap();
    let id = req.id.to_hex();
    let t1 = Instant::now();
    ws.send(text(json!(["EVENT", req]))).await.ok();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut refused = None;
    loop {
        let m = match tokio::time::timeout_at(deadline, ws.next()).await {
            Ok(Some(Ok(Message::Text(t)))) => t,
            Ok(Some(Ok(Message::Close(f)))) => {
                let why = f.map(|f| f.reason.to_string()).unwrap_or_default();
                return json!({"outcome": format!("closed by the relay ({why})"), "connect_ms": connect_ms, "refused": refused});
            }
            Ok(Some(Ok(_))) => continue,
            Ok(_) => return json!({"outcome": "closed by the relay", "connect_ms": connect_ms, "refused": refused}),
            Err(_) => return json!({"outcome": "no reply in 10 s", "connect_ms": connect_ms, "refused": refused}),
        };
        let v: Value = serde_json::from_str(&m).unwrap_or(Value::Null);
        match v[0].as_str() {
            Some("OK") if v[1] == id.as_str() && v[2] == false => refused = v[3].as_str().map(String::from),
            Some("EVENT") if v[2]["content"] == id.as_str() => {
                let rtt = t1.elapsed().as_secs_f64() * 1000.0;
                // Stay connected, as a customer would; the socket is kept open
                // until the end of the run by leaking it into a task.
                tokio::spawn(async move { while let Some(Ok(_)) = ws.next().await {} });
                return json!({"outcome": "served", "connect_ms": connect_ms, "round_trip_ms": rtt});
            }
            _ => {}
        }
    }
}

pub async fn run(a: &[String]) {
    let bin = a.first().expect("relay binary").clone();
    let out = a.get(1).expect("output file").clone();
    let sockets: usize = a.get(2).map_or(600, |s| s.parse().unwrap());
    let addresses: usize = a.get(3).map_or(19, |s| s.parse().unwrap());
    let engaged = a.get(4).is_some_and(|m| m == "engaged");
    let probes: usize = a.get(5).map_or(20, |s| s.parse().unwrap());
    let warmup: u64 = a.get(6).map_or(15, |s| s.parse().unwrap());

    let service_keys = Keys::generate();
    let (port, stats_port) = (free_port(), free_port());
    let mut relay = start_relay(&bin, &service_keys, port, stats_port);
    let pid = relay.id();
    let c = Arc::new(Counters::default());
    let (ready, stop) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
    let svc = tokio::spawn(service(
        port,
        service_keys.clone(),
        c.clone(),
        ready.clone(),
        stop.clone(),
    ));
    while !ready.load(Relaxed) {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let attack = Arc::new(Attack::default());
    let attack_stop = Arc::new(AtomicBool::new(false));
    let (shared, own) = (Arc::new(Incumbents::default()), Arc::new(Incumbents::default()));
    for k in 0..8 {
        incumbent(port, "13.0.0.1".into(), shared.clone(), attack_stop.clone()).await;
        incumbent(port, format!("13.1.{k}.1"), own.clone(), attack_stop.clone()).await;
    }
    let mut tasks = vec![];
    for i in 0..sockets {
        let j = i % addresses;
        let ip = format!("11.{}.{}.1", j / 250, j % 250);
        tasks.push(tokio::spawn(attacker(
            port,
            ip,
            engaged,
            attack.clone(),
            attack_stop.clone(),
        )));
        if i % 50 == 49 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    tokio::time::sleep(Duration::from_secs(warmup)).await;
    let held_before = attack.held.load(Relaxed);
    let stats_before = reqwest_stats(stats_port).await;

    let mut results = vec![];
    let mut running = vec![];
    for k in 0..probes {
        let ip = format!("12.{}.{}.1", k / 250, k % 250);
        running.push(tokio::spawn(probe(port, ip, service_keys.public_key())));
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    for t in running {
        results.push(t.await.unwrap());
    }
    let served: Vec<&Value> = results.iter().filter(|r| r["outcome"] == "served").collect();
    let mut connect: Vec<f64> = results.iter().filter_map(|r| r["connect_ms"].as_f64()).collect();
    let mut rtt: Vec<f64> = served.iter().filter_map(|r| r["round_trip_ms"].as_f64()).collect();
    connect.sort_by(f64::total_cmp);
    rtt.sort_by(f64::total_cmp);
    let med = |v: &[f64]| {
        if v.is_empty() {
            Value::Null
        } else {
            json!(v[v.len() / 2])
        }
    };
    let mut outcomes = serde_json::Map::new();
    for r in &results {
        let k = r["outcome"].as_str().unwrap_or("?").to_string();
        let n = outcomes.get(&k).and_then(Value::as_u64).unwrap_or(0);
        outcomes.insert(k, json!(n + 1));
    }
    let rss = rss_kib(pid);
    if let Ok(h) = std::env::var("BENCH_HOLD_SECS") {
        eprintln!("holding for {h} s: operator page on {stats_port}");
        tokio::time::sleep(Duration::from_secs(h.parse().unwrap_or(60))).await;
    }
    let stats = reqwest_stats(stats_port).await;
    let held_after = attack.held.load(Relaxed);
    let incumbents = json!({"shared_address": shared.report(), "own_address": own.report()});
    attack_stop.store(true, Relaxed);
    stop.store(true, Relaxed);
    let _ = relay.kill();
    let _ = relay.wait();
    for t in tasks {
        t.abort();
    }
    svc.abort();
    let pick = |v: &Value| {
        json!({
            "connections": v["connections"], "probation": v["probation"],
            "turned_away": v["connections_refused"], "probation_closed": v["probation_closed"],
            "evicted": v["evicted"], "evicted_quiet": v["evicted_quiet"],
        })
    };
    let result = json!({
        "mode": if engaged { "engaged" } else { "quiet" },
        "attack_sockets": sockets,
        "attack_addresses": addresses,
        "max_connections": std::env::var("BENCH_MAX_CONNECTIONS").unwrap_or_else(|_| "4096".into()),
        "version": stats["version"],
        "attack": {
            "held_before_probes": held_before,
            "held_at_end": held_after,
            "connects": attack.connects.load(Relaxed),
            "turned_away": attack.turned_away.load(Relaxed),
            "closed_by_relay": attack.closed_by_relay.load(Relaxed),
        },
        "incumbents": incumbents,
        "probes": probes,
        "probes_served": served.len(),
        "probe_outcomes": outcomes,
        "probe_connect_ms_median": med(&connect),
        "probe_round_trip_ms_median": med(&rtt),
        "probe_results": results,
        "relay_before_probes": pick(&stats_before),
        "relay_at_end": pick(&stats),
        "relay_rss_kib": rss,
    });
    std::fs::write(&out, serde_json::to_string_pretty(&result).unwrap()).unwrap();
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "mode": result["mode"], "version": result["version"], "addresses": addresses,
            "served": format!("{}/{}", served.len(), probes), "outcomes": result["probe_outcomes"],
            "connect_ms": result["probe_connect_ms_median"], "rtt_ms": result["probe_round_trip_ms_median"],
            "attack": result["attack"], "incumbents": result["incumbents"],
            "relay": result["relay_at_end"], "rss_kib": rss,
        }))
        .unwrap()
    );
}
