//! Node platforms (umbrelOS, StartOS): what their packages tell the relay,
//! and setup mode. A package declares where the relay runs and the addresses
//! the platform gives it. Without its settings the relay then waits, refuses
//! every connection and shows what to enter, instead of exiting into a
//! restart loop; the platform restarts it once the settings change.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;

use crate::config::{addr, csv, urls, Config, Get, ENV_WHITELIST};
use crate::http::{read_head, respond, Request, Response};
use crate::networks::Network;
use crate::web::{asset, esc, html, page};

pub const ENV_PLATFORM: &str = "DEADHOP_RELAY_PLATFORM";
pub const ENV_PLATFORM_URLS: &str = "DEADHOP_RELAY_PLATFORM_URLS";
/// Where umbrelOS serves the relay on the app's one port: everything else
/// there is the operator page, behind the Umbrel login.
pub const RELAY_PATH: &str = "/relay";
/// Setup pages answered at once; the rest wait to be accepted.
const SETUP_CONNECTIONS: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Umbrel,
    Startos,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Umbrel => "umbrelOS",
            Kind::Startos => "StartOS",
        }
    }

    /// Where the settings are entered.
    fn settings(self) -> &'static str {
        match self {
            Kind::Umbrel => {
                "Right-click the deadhop relay icon, then <b>Settings → Advanced → Environment variables</b>. Save, \
                 and umbrelOS restarts the relay."
            }
            Kind::Startos => {
                "In StartOS, open deadhop relay, then <b>Actions → Configure</b>. If deadhop payments runs on this \
                 server, choose it there and its keys are filled in for you. Save, and StartOS restarts the relay."
            }
        }
    }

    /// How to give the relay an address the whole internet can use.
    fn public(self) -> &'static str {
        match self {
            Kind::Umbrel => {
                "Point a tunnel or reverse proxy with your domain (the Cloudflare Tunnel app, for example) at \
                 <code>http://deadhop-relay_relay_1:7447</code>, then enter <code>wss://your-domain</code> as \
                 <code>DEADHOP_RELAY_PUBLIC_URLS</code>. That port serves the relay and its public status page, never \
                 this page."
            }
            Kind::Startos => {
                "Add a public domain to the <b>Relay</b> interface in StartOS. It appears in the list above by itself. \
                 Keep the <b>Operator page</b> interface private: it has no sign-in."
            }
        }
    }

    /// How to give it an onion address.
    fn onion(self) -> &'static str {
        match self {
            Kind::Umbrel => "Turn on <b>Remote Tor access</b> in Umbrel's settings, then restart this app.",
            Kind::Startos => "Install the Tor service, then add an onion address to the <b>Relay</b> interface.",
        }
    }
}

/// What the platform's package says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Platform {
    pub kind: Kind,
    /// The addresses the platform gives the relay (`.local`, LAN, onion):
    /// shown to the operator only, and accepted in AUTH.
    pub urls: Vec<String>,
}

/// The platform's id, if one is declared.
fn kind(get: Get) -> Result<Option<Kind>, String> {
    match get(ENV_PLATFORM).as_deref().map(str::trim) {
        None | Some("") => Ok(None),
        Some("umbrel") => Ok(Some(Kind::Umbrel)),
        Some("startos") => Ok(Some(Kind::Startos)),
        Some(o) => Err(format!("{ENV_PLATFORM} must be umbrel or startos, not '{o}'")),
    }
}

/// umbrelOS's stand-ins for an onion address that does not exist (yet).
fn placeholder(url: &str) -> bool {
    ["not-enabled.onion", "notyetset.onion"].contains(&crate::state::host_of(url).as_str())
}

impl Platform {
    pub fn from_env(get: Get) -> Result<Option<Platform>, String> {
        let Some(kind) = kind(get)? else {
            return match csv(get, ENV_PLATFORM_URLS).is_empty() {
                true => Ok(None),
                false => Err(format!("{ENV_PLATFORM_URLS} needs {ENV_PLATFORM}")),
            };
        };
        let mut urls = urls(get, ENV_PLATFORM_URLS, Network::Clearnet)?;
        urls.retain(|u| !placeholder(u));
        Ok(Some(Platform { kind, urls }))
    }
}

/// The request's path under [`RELAY_PATH`], when that is where it goes.
pub fn relay_path(path: &str) -> Option<String> {
    let rest = path.strip_prefix(RELAY_PATH)?;
    match rest.chars().next() {
        None | Some('/') if rest.len() < 2 => Some("/".into()),
        Some('/') => Some(rest.into()),
        Some('?') => Some(format!("/{rest}")),
        _ => None,
    }
}

/// What an address is good for, as the operator page says it.
fn reach(url: &str, public: bool) -> &'static str {
    if crate::state::host_of(url).ends_with(".onion") {
        "through Tor: deadhop with its relays through Tor, and clients that use Tor"
    } else if public {
        "everyone: customers' browsers and the service"
    } else {
        "browsers on your own network that trust this device's certificate; the service cannot use it"
    }
}

/// The operator page's "Connect deadhop" section.
pub fn connect(cfg: &Config) -> String {
    let Some(p) = &cfg.platform else {
        return String::new();
    };
    let all = || {
        let public = cfg.public_urls.iter().map(|u| (u, true));
        public.chain(
            p.urls
                .iter()
                .filter(|u| !cfg.public_urls.contains(u))
                .map(|u| (u, is_public(p.kind, u))),
        )
    };
    let rows: String = all()
        .map(|(u, public)| format!("<tr><td><code>{}</code></td><td>{}</td></tr>", esc(u), reach(u, public)))
        .collect();
    let list = if rows.is_empty() {
        "<p>No address yet: the relay accepts whatever name a client dials.</p>".to_string()
    } else {
        format!(
            "<table class=\"addrs\"><tbody>{rows}</tbody></table><p class=\"muted\">Clients must use one of these: the \
relay refuses to authenticate a connection that names another address.</p>"
        )
    };
    let mut steps = String::new();
    if !all().any(|(u, public)| public && reach(u, true).starts_with("everyone")) {
        steps += &format!(
            "<li><b>For customers, add a public address.</b> {}</li>",
            p.kind.public()
        );
    }
    if !all().any(|(u, _)| crate::state::host_of(u).ends_with(".onion")) {
        steps += &format!("<li><b>Without a domain, use Tor.</b> {}</li>", p.kind.onion());
    }
    steps += "<li><b>Add the address to deadhop.</b> In the dashboard, under <b>Network › Relays</b>, add one the \
service can use: a public address, or an onion one if deadhop's <b>Relays through Tor</b> setting is on. The key below turns green once it is connected.</li>";
    format!("<h2>Connect deadhop</h2><div class=\"card\">{list}<ol>{steps}</ol></div>")
}

/// Whether an address from the platform is for everyone. StartOS lists its
/// public domains there; umbrelOS has none.
fn is_public(kind: Kind, url: &str) -> bool {
    let host = crate::state::host_of(url);
    kind == Kind::Startos && host.parse::<IpAddr>().is_err() && !host.ends_with(".local") && !host.ends_with(".onion")
}

/// The relay without usable settings, on a platform.
#[derive(Debug)]
pub struct Setup {
    pub kind: Kind,
    /// Why the configuration was refused.
    pub problem: String,
    /// Nothing was entered yet, so there is no mistake to point at.
    pub fresh: bool,
    pub listen: Option<SocketAddr>,
    pub stats_listen: Option<SocketAddr>,
}

impl Setup {
    /// Setup mode for a configuration refused with `problem`, or `None` when
    /// no platform runs the relay (it then exits, as it always did).
    pub fn new(raw: Get, problem: &str) -> Option<Setup> {
        let get: Get = &|k| raw(k).filter(|v| !v.trim().is_empty());
        Some(Setup {
            kind: kind(get).ok().flatten()?,
            problem: problem.into(),
            fresh: get(ENV_WHITELIST).is_none() && problem.contains("is required"),
            listen: addr(get, "DEADHOP_RELAY_LISTEN", "0.0.0.0:7447").ok()?,
            stats_listen: addr(get, "DEADHOP_RELAY_STATS_LISTEN", "127.0.0.1:7448").ok()?,
        })
    }

    pub fn page(&self) -> String {
        let problem = if self.fresh {
            String::new()
        } else {
            format!(
                "<div class=\"card\"><p><b>The settings were refused.</b> {}</p></div>",
                esc(&self.problem)
            )
        };
        let body = format!(
            "<h1>Set up your relay</h1><p class=\"lead\">The relay is installed and waiting. It carries nothing until \
it knows whose messages to carry.</p>{problem}<h2>1. Copy your deadhop keys</h2><div class=\"card\"><p>In the deadhop \
dashboard, at the bottom of <b>Overview</b>, copy the <b>invoices</b> key and the <b>admin</b> key. For an admin-only \
relay, the admin key is enough. These are public keys (<code>npub1…</code>): never enter a secret key \
(<code>nsec1…</code>) here.</p></div><h2>2. Enter them</h2><div class=\"card\"><p>{settings}</p>\
<p><code>{ENV_WHITELIST}</code> = <code>invoices=npub1…,admin=npub1…</code></p></div>\
<h2>3. Come back here</h2><div class=\"card\"><p>This page becomes the operator page. It lists the relay's addresses, \
says which one to give deadhop, and shows when the service is connected.</p></div>",
            settings = self.kind.settings(),
        );
        page("Setup", "relay · setup", "", &body, self.kind.label())
    }

    /// Answer a request: the setup page on the operator's listener, and a
    /// refusal everywhere else.
    pub fn route(&self, req: &Request, operator: bool) -> Response {
        let path = req.path.split('?').next().unwrap_or_default();
        match path {
            "/health" => Response::text(200, "ok"),
            "/" if operator && req.websocket_key().is_none() => html(self.page()),
            _ => asset(path)
                .filter(|_| operator)
                .unwrap_or_else(|| Response::text(503, "this relay is waiting for its settings")),
        }
    }

    /// Serve the setup page until the process is told to stop.
    pub async fn serve(self) -> std::io::Result<()> {
        let sh = Arc::new(self);
        let mut tasks = tokio::task::JoinSet::new();
        let doors = [(sh.listen, false), (sh.stats_listen, true)];
        for (a, operator) in doors.into_iter().filter_map(|(a, o)| Some((a?, o))) {
            let l = TcpListener::bind(a).await?;
            eprintln!("deadhop-relay: waiting for its settings on {}", l.local_addr()?);
            tasks.spawn(setup_loop(sh.clone(), l, operator));
        }
        eprintln!("deadhop-relay: {}", sh.problem);
        crate::signalled().await;
        Ok(())
    }
}

async fn setup_loop(sh: Arc<Setup>, l: TcpListener, operator: bool) {
    let slots = Arc::new(tokio::sync::Semaphore::new(SETUP_CONNECTIONS));
    loop {
        let slot = slots.clone().acquire_owned().await;
        let (accepted, sh) = (l.accept().await, sh.clone());
        tokio::spawn(async move {
            let _slot = slot;
            let Ok((mut s, _)) = accepted else { return };
            let head = tokio::time::timeout(Duration::from_secs(5), read_head(&mut s)).await;
            if let Ok(Ok((req, _))) = head {
                let _ = respond(&mut s, sh.route(&req, operator), req.method == "HEAD").await;
            }
        });
    }
}

/// `deadhop-relay ready`: whether the relay running with this environment
/// serves, asked on its operator listener. For health checks in an image
/// with no shell.
pub fn ready(raw: Get) -> Result<(), String> {
    let get: Get = &|k| raw(k).filter(|v| !v.trim().is_empty());
    let mut at = addr(get, "DEADHOP_RELAY_STATS_LISTEN", "127.0.0.1:7448")?.ok_or("the operator page is off")?;
    if at.ip().is_unspecified() {
        at.set_ip(Ipv4Addr::LOCALHOST.into());
    }
    let wait = Duration::from_secs(2);
    let ask = || -> std::io::Result<String> {
        let mut s = TcpStream::connect_timeout(&at, wait)?;
        s.set_read_timeout(Some(wait))?;
        s.write_all(b"GET /ready HTTP/1.1\r\nHost: localhost\r\n\r\n")?;
        let mut answer = String::new();
        s.read_to_string(&mut answer)?;
        Ok(answer)
    };
    match ask() {
        Ok(a) if a.starts_with("HTTP/1.1 200 ") => Ok(()),
        Ok(a) => Err(a.lines().last().unwrap_or_default().into()),
        Err(e) => Err(format!("{at}: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::tests::{config, HEX, NPUB};
    use crate::config::ENV_PUBLIC;
    use crate::state::Shared;
    use crate::web::operator_page;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const ONION: &str = "ws://k7m3x2p4vq5zl6n8a7rjw3e9tthd4ysq2bgm5c6uv7xn2pqe5ar4lyid.onion/relay";
    const LAN: &str = "wss://umbrel.local:3091/relay";

    fn on(platform: &str, urls: &str, public: &str) -> Config {
        config(&[
            (ENV_WHITELIST, HEX),
            (ENV_PLATFORM, platform),
            (ENV_PLATFORM_URLS, urls),
            ("DEADHOP_RELAY_PUBLIC_URLS", public),
        ])
        .unwrap()
    }

    fn setup(pairs: &[(&str, &str)]) -> Option<Setup> {
        let e = config(pairs).unwrap_err();
        let get = |k: &str| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| v.to_string());
        Setup::new(&get, &e)
    }

    fn request(method: &str, path: &str) -> Request {
        Request {
            method: method.into(),
            path: path.into(),
            headers: vec![],
        }
    }

    async fn ask(at: SocketAddr, request: &str) -> String {
        let mut s = tokio::net::TcpStream::connect(at).await.unwrap();
        s.write_all(request.as_bytes()).await.unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out).await;
        out
    }

    #[test]
    fn a_platform_declares_its_addresses() {
        let p = on("umbrel", &format!("{LAN}, ws://notyetset.onion/relay,{ONION}"), "")
            .platform
            .unwrap();
        assert_eq!(
            (p.kind, p.urls),
            (Kind::Umbrel, vec![LAN.to_string(), ONION.to_string()])
        );
        assert_eq!(config(&[(ENV_WHITELIST, HEX)]).unwrap().platform, None);
        let e = config(&[(ENV_WHITELIST, HEX), (ENV_PLATFORM, "toaster")]).unwrap_err();
        assert!(e.contains("umbrel or startos"), "{e}");
        let e = config(&[(ENV_WHITELIST, HEX), (ENV_PLATFORM_URLS, LAN)]).unwrap_err();
        assert!(e.contains("needs DEADHOP_RELAY_PLATFORM"), "{e}");
        assert!(config(&[
            (ENV_WHITELIST, HEX),
            (ENV_PLATFORM, "umbrel"),
            (ENV_PLATFORM_URLS, "http://x")
        ])
        .is_err());
    }

    #[test]
    fn only_the_relay_path_reaches_the_relay() {
        for (path, want) in [
            ("/relay", Some("/")),
            ("/relay/", Some("/")),
            ("/relay?x=1", Some("/?x=1")),
            ("/relay/stats.json", Some("/stats.json")),
            ("/relayed", None),
            ("/", None),
            ("/stats.json", None),
        ] {
            assert_eq!(relay_path(path).as_deref(), want, "{path}");
        }
    }

    #[test]
    fn auth_takes_the_platforms_addresses_and_no_other() {
        let sh = Shared::new(on("umbrel", LAN, "wss://relay.example.com"));
        assert_eq!(sh.hosts(Some("evil.example")), ["relay.example.com", "umbrel.local"]);
        let sh = Shared::new(on("umbrel", "", ""));
        assert_eq!(sh.hosts(Some("dialled.example")), ["dialled.example"]);
    }

    #[test]
    fn the_operator_page_says_which_address_to_use() {
        // Nothing configured: both ways to get an address, and no table.
        let page = operator_page(&Shared::new(on("umbrel", "", "")));
        assert!(
            page.contains("Running on umbrelOS") && page.contains("No address yet"),
            "{page}"
        );
        assert!(page.contains("add a public address") && page.contains("Remote Tor access"));
        // Umbrel's own names are never public.
        let page = operator_page(&Shared::new(on("umbrel", &format!("{LAN},{ONION}"), "")));
        assert!(page.contains("the service cannot use it") && page.contains("through Tor: deadhop"));
        assert!(page.contains("add a public address") && !page.contains("Remote Tor access"));
        // A public address: that step is gone, and it is listed once.
        let page = operator_page(&Shared::new(on(
            "startos",
            "wss://r.example.com",
            "wss://r.example.com",
        )));
        assert!(page.contains("everyone: customers") && !page.contains("add a public address"));
        assert!(page.contains("Install the Tor service"));
        assert_eq!(page.matches("<td><code>wss://r.example.com").count(), 1);
        // StartOS lists public domains among its own; its other names are not public.
        let page = operator_page(&Shared::new(on("startos", "wss://r.example.com", "")));
        assert!(!page.contains("add a public address"));
        let page = operator_page(&Shared::new(on("startos", "wss://192.0.2.7:443,wss://start.local", "")));
        assert!(page.contains("Add a public domain to the <b>Relay</b> interface"));
        // Without a platform, the page is as it was.
        let page = operator_page(&Shared::new(config(&[(ENV_WHITELIST, HEX)]).unwrap()));
        assert!(page.contains("keep it on loopback") && !page.contains("Connect deadhop"));
    }

    #[test]
    fn setup_mode_needs_a_platform_and_usable_listeners() {
        assert!(setup(&[]).is_none());
        assert!(setup(&[(ENV_PLATFORM, "toaster")]).is_none());
        assert!(setup(&[(ENV_PLATFORM, "umbrel"), ("DEADHOP_RELAY_LISTEN", "x")]).is_none());
        assert!(setup(&[(ENV_PLATFORM, "umbrel"), ("DEADHOP_RELAY_STATS_LISTEN", "x")]).is_none());
        let s = setup(&[(ENV_PLATFORM, "startos"), (ENV_PUBLIC, " ")]).unwrap();
        assert!(s.fresh && s.page().contains("Actions → Configure"));
        assert!(!s.page().contains("refused"));
        let s = setup(&[(ENV_PLATFORM, "umbrel"), (ENV_WHITELIST, "admin=<npub>")]).unwrap();
        assert!(!s.fresh && s.page().contains("The settings were refused."));
        assert!(s.page().contains("admin=&lt;npub&gt;") && s.page().contains("Environment variables"));
    }

    #[test]
    fn setup_mode_answers_only_its_page() {
        let s = setup(&[(ENV_PLATFORM, "umbrel")]).unwrap();
        assert_eq!(s.route(&request("GET", "/?x"), true).status, 200);
        assert_eq!(s.route(&request("GET", "/assets/relay.css"), true).status, 200);
        assert_eq!(s.route(&request("GET", "/health"), false).status, 200);
        for (path, operator) in [
            ("/", false),
            ("/assets/relay.css", false),
            ("/ready", true),
            ("/relay", true),
        ] {
            assert_eq!(s.route(&request("GET", path), operator).status, 503, "{path}");
        }
    }

    #[tokio::test]
    async fn the_setup_page_is_served() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = l.local_addr().unwrap();
        let s = Arc::new(setup(&[(ENV_PLATFORM, "umbrel")]).unwrap());
        let task = tokio::spawn(setup_loop(s, l, true));
        assert!(ask(at, "GET / HTTP/1.1\r\n\r\n").await.contains("Set up your relay"));
        let head = ask(at, "HEAD / HTTP/1.1\r\n\r\n").await;
        assert!(head.starts_with("HTTP/1.1 200") && !head.contains("Set up"));
        assert_eq!(ask(at, "\0nonsense\r\n\r\n").await, "");
        task.abort();
    }

    #[tokio::test]
    async fn umbrel_serves_the_relay_and_the_operator_page_on_one_port() {
        for (platform, info, relay) in [("umbrel", "supported_nips", "101 "), ("startos", "not found", "404 ")] {
            let r = crate::server::start(
                config(&[
                    (ENV_WHITELIST, HEX),
                    (ENV_PLATFORM, platform),
                    ("DEADHOP_RELAY_LISTEN", "127.0.0.1:0"),
                    ("DEADHOP_RELAY_STATS_LISTEN", "127.0.0.1:0"),
                ])
                .unwrap(),
            )
            .await
            .unwrap();
            let at = r.stats_addr.unwrap();
            assert!(ask(at, "GET / HTTP/1.1\r\n\r\n").await.contains(NPUB));
            let a = ask(at, "GET /relay HTTP/1.1\r\nAccept: application/nostr+json\r\n\r\n").await;
            assert!(a.contains(info) && !a.contains(NPUB), "{a}");
            let mut s = tokio::net::TcpStream::connect(at).await.unwrap();
            s.write_all(
                b"GET /relay HTTP/1.1\r\nHost: umbrel.local\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
            )
            .await
            .unwrap();
            let mut buf = [0u8; 13];
            s.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf[9..], relay.as_bytes());
            r.stop().await;
        }
    }

    #[test]
    fn ready_asks_the_operator_listener() {
        let ready_at = |v: String| ready(&move |k| (k == "DEADHOP_RELAY_STATS_LISTEN").then(|| v.clone()));
        assert!(ready_at("off".into()).unwrap_err().contains("is off"));
        assert!(ready_at("nonsense".into()).is_err());
        for (answer, want) in [
            ("HTTP/1.1 200 OK\r\n\r\nready", Ok(())),
            ("HTTP/1.1 503 x\r\n\r\nwaiting", Err("waiting".to_string())),
        ] {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = l.local_addr().unwrap().port();
            let t = std::thread::spawn(move || {
                let (mut s, _) = l.accept().unwrap();
                let mut buf = [0u8; 256];
                let _ = s.read(&mut buf).unwrap();
                s.write_all(answer.as_bytes()).unwrap();
            });
            assert_eq!(ready_at(format!("0.0.0.0:{port}")), want);
            t.join().unwrap();
            assert!(ready_at(format!("127.0.0.1:{port}")).is_err(), "nothing listens now");
        }
    }
}
