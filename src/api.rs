//! The REST management API (roadmap C12).
//!
//! pfSense/OPNsense expose a Web UI + API; a core Sentinel principle is **one
//! config model** — the CLI, this API and (later) the Web UI all drive the same
//! versioned config tree, so there is no UI-vs-CLI drift. This module is the API
//! slice of that: an HTTP server over the *same* [`Appliance`] document the
//! `configure` shell edits and the same operational `show` data.
//!
//! Everything here is a thin transport over existing logic — it invents no new
//! config surface:
//!
//! - `PUT /api/v1/config` parses the body with [`Appliance::from_json`] (the same
//!   parse+validate the CLI runs), applies it with [`repl::apply_live`] — the
//!   exact live-apply path a CLI `commit` takes — and persists it with
//!   [`session::persist_appliance`], the same save path the CLI `save` uses.
//! - `GET /api/v1/config` returns the running [`Appliance`] as JSON, while
//!   `PUT /api/v1/config-sync` accepts a peer's shared configuration and keeps
//!   receiver-local identity intact.
//! - `GET /api/v1/status` and `GET /api/v1/show/*` surface the operational state
//!   the `show` commands report.
//! - `GET /` serves the staged web console ([`crate::webui`]); confirmed management
//!   transactions and live SSE telemetry share the same model and runtime sources.
//!
//! Auth is a bearer token — the machine token (0600 file or `$SENTINEL_API_TOKEN`),
//! or a signed-in session's — required on every endpoint except `/api/v1/health`.
//! The server binds localhost by default; widen it with `--listen 0.0.0.0:<port>`.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use anyhow::{Context, Result, anyhow};
use axum::{
    Json, Router,
    extract::{ConnectInfo, Path as UrlPath, Request, State},
    http::{StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::Engine;
use serde_json::{Value, json};

use crate::capture;
use crate::config::Appliance;
use crate::redact::{self, Disclosure, REDACTED, redact_secrets};
use crate::repl::{self, Apply};
use crate::session;
use crate::system;

/// The default listen address — localhost, so the API is not exposed off-box
/// unless the operator explicitly widens it with `--listen`.
pub const DEFAULT_LISTEN: &str = "127.0.0.1:8080";
/// The default bearer-token file (0600, persistent, never in the image).
pub const DEFAULT_TOKEN_PATH: &str = "/var/lib/sentinel/api-token";

/// Shared handler state: the bearer token, the running-config path, and how a
/// `PUT` applies the config live (the same [`Apply`] a CLI `commit` uses).
pub struct ApiState {
    pub telemetry: Arc<crate::telemetry::Hub>,
    pub(crate) updates: Arc<crate::update_observer::Observer>,
    /// The bearer token every request (except `/api/v1/health`) must present.
    pub token: String,
    pub token_path: Option<PathBuf>,
    pub tls_pin: Option<String>,
    /// The running/boot config a `GET` reads and a `PUT` writes.
    pub config_path: PathBuf,
    /// Whether/where a `PUT` applies the config to the running system.
    pub apply: Apply,
    /// Directory holding one record per signed-in session (see
    /// [`crate::api_session`]).
    ///
    /// A session token rather than the password on every request: the password
    /// is checked once, at sign-in, by the deliberately slow hash, and what a
    /// client then presents is a bearer that can be expired and withdrawn on
    /// its own.
    pub tokens_dir: PathBuf,
    /// Who is asked when the local password does not decide: the configured
    /// RADIUS, LDAP and TACACS+ servers. A field rather than a direct call so a
    /// test can stand a directory of its own here — the only way to prove a
    /// directory sign-in end to end without a server on the network.
    directory: Arc<dyn Authenticator>,
}

impl ApiState {
    fn appliance(&self) -> Result<Appliance> {
        if self.apply.enabled {
            Appliance::load_active(&self.config_path)
        } else {
            Appliance::load(&self.config_path)
        }
    }
}

/// Where signed-in sessions live when the machine token's directory cannot be
/// determined. One file per session, 0600, beside the machine token.
pub const DEFAULT_TOKENS_DIR: &str = "/var/lib/sentinel/api-tokens";

/// Who is asking, and what they may do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    /// The account name, or `None` for the machine token and the peer.
    pub user: Option<String>,
    /// What this caller may do.
    pub permission: crate::config::Permission,
    /// Which kind of bearer authenticated the caller.
    pub credential: Credential,
}

/// The three kinds of bearer the API accepts.
///
/// They used to be two: when config-sync was configured, its operator-chosen
/// secret was *written into* the machine token file, so the string an HA peer
/// presents — and the key of the unauthenticated enrollment proof — was the
/// full-access, never-expiring local credential (CTRL-01). It no longer is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Credential {
    /// The local machine token (`/var/lib/sentinel/api-token`, root-only, or
    /// `$SENTINEL_API_TOKEN`): full access. Random unless an operator replaced
    /// it by hand, and never the config-sync secret.
    Machine,
    /// The `system config-sync secret`, presented by an HA / config-sync peer:
    /// it may read what a read-only account reads (the stack view), and write
    /// exactly the two synchronization routes ([`peer_may`]). What a push or a
    /// pairing may change is fenced on the receiving side
    /// ([`crate::configsync::keep_member_trust`]).
    Peer,
    /// A signed-in account's session ([`crate::api_session`]).
    Session,
}

/// Serve the REST API until the process is stopped. Loads (or generates) the
/// bearer token, then binds `listen` and serves the router.
pub async fn serve(listen: &str, config: &Path, apply: Apply, token_file: &Path) -> Result<()> {
    // A client that hangs up while this is writing must not end the service.
    // See [`crate::system::ignore_sigpipe`] — without it the server dies on the
    // first `curl … | grep -q`, and systemd calls that a clean exit.
    crate::system::ignore_sigpipe();
    // Independent systemd workers have a different working directory. Carry
    // the selected document's absolute identity across every process boundary.
    let config_path = std::path::absolute(config).context("resolving the configuration path")?;
    let token_path = std::path::absolute(token_file).context("resolving the token path")?;
    let (config, token_file) = (config_path.as_path(), token_path.as_path());
    let token = load_or_create_token(token_file)?;
    let addr: SocketAddr = listen
        .parse()
        .with_context(|| format!("parsing --listen {listen:?} (want host:port)"))?;
    // Installed before anything can take a while: the unit's ExecReload sends
    // SIGHUP, whose default action would end the service.
    let hangups = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        .context("installing the SIGHUP (certificate reload) handler")?;
    let tls_files = resolve_web_tls(config, token_file, &addr)?;
    let tls_pin = tls_files
        .as_ref()
        .map(|(cert, _)| system::cert_pubkey_pin(cert))
        .transpose()?;
    let served_pin = tls_pin.clone();
    let state = Arc::new(ApiState {
        telemetry: Arc::default(),
        updates: Arc::default(),
        token,
        token_path: std::env::var("SENTINEL_API_TOKEN")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .is_none()
            .then(|| token_file.to_path_buf()),
        tls_pin,
        config_path: config.to_path_buf(),
        apply,
        // Beside the machine token, wherever that was put. Deriving it rather
        // than hard-coding the appliance path means an off-box run — the one an
        // operator uses to look at the console — mints its accounts somewhere it
        // can actually write.
        tokens_dir: token_file
            .parent()
            .map(|d| d.join("api-tokens"))
            .unwrap_or_else(|| PathBuf::from(DEFAULT_TOKENS_DIR)),
        directory: Arc::new(ConfiguredServers),
    });
    // Withdraw the sessions whose account or grant changed while the API was
    // down, and the per-account token files of the scheme sessions replaced.
    // Re-done on every `PUT` (which restarts nothing) by the same call below.
    if let Err(e) = sync_user_tokens(&state) {
        eprintln!("warning: could not reconcile API sessions: {e:#}");
    }
    if !state.apply.enabled {
        let path = state.config_path.clone();
        tokio::spawn(async move {
            loop {
                let path = path.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    crate::safe_apply::recover(&path, &Apply::off(), false, false)
                })
                .await;
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
        });
    }
    let app = router(state);
    // Bound here, not inside the server: a start at boot can come before the
    // address is configured (#160), and systemd must hear "ready" only once
    // the listener exists.
    let listener =
        crate::api_listener::bind_when_configured(addr, crate::api_listener::ADDRESS_WAIT)
            .await
            .with_context(|| format!("binding the management API to {addr}"))?;

    match tls_files {
        // HTTPS (H3, the default): the console/API terminate TLS so passwords,
        // TOTP codes and bearer tokens never cross the wire in the clear.
        Some((cert, key)) => {
            install_crypto_provider();
            match system::cert_pubkey_pin(&cert) {
                Ok(pin) => eprintln!(
                    "sentinel api listening on https://{addr} (bearer-token auth; token at {}; \
                     TLS pin sha256//{pin} — pin this on a config-sync peer)",
                    token_file.display()
                ),
                Err(_) => eprintln!(
                    "sentinel api listening on https://{addr} (bearer-token auth; token at {})",
                    token_file.display()
                ),
            }
            let tls = axum_server::tls_rustls::RustlsConfig::from_pem_file(&cert, &key)
                .await
                .with_context(|| {
                    format!(
                        "loading the management TLS certificate ({}) + key ({})",
                        cert.display(),
                        key.display()
                    )
                })?;
            spawn_tls_renewal(
                tls.clone(),
                config.to_path_buf(),
                token_file.to_path_buf(),
                addr,
                served_pin,
                hangups,
            );
            crate::api_listener::notify_ready();
            // The connection budget (CTRL-05) and the peer address the sign-in
            // and bearer budgets count both come from the limited listener.
            crate::api_listener::serve(listener, app, Some(tls), crate::api_listener::LIMITS)
                .await
                .context("serving the management API over HTTPS")?;
        }
        // Opt-in plaintext (`[services.web] tls = false`): loopback/dev, or behind
        // an external TLS terminator. Say plainly that it is unencrypted.
        None => {
            eprintln!(
                "sentinel api listening on http://{addr} (bearer-token auth; token at {}) — \
                 PLAINTEXT: tls is disabled, so use this only on a trusted or loopback network",
                token_file.display()
            );
            crate::api_listener::notify_ready();
            crate::api_listener::serve(listener, app, None, crate::api_listener::LIMITS)
                .await
                .with_context(|| format!("serving the REST API on {addr}"))?;
        }
    }
    Ok(())
}

/// Decide how the management server terminates TLS (H3). Returns the PEM
/// certificate and key paths to serve HTTPS with, or `None` when `[services.web]
/// tls = false` deliberately asked for plaintext. With no operator-supplied
/// certificate, a self-signed one is persisted beside the API token. Renew a
/// missing address or expiring certificate using the SAME persistent key, so
/// the A/B-stable public-key pin survives rebinds, reboots and image updates.
pub(crate) fn resolve_web_tls(
    config: &Path,
    token_file: &Path,
    addr: &SocketAddr,
) -> Result<Option<(PathBuf, PathBuf)>> {
    let listener = std::env::var_os("SENTINEL_API_LISTENER_CONFIG").map(PathBuf::from);
    let web = web_settings(config, listener.as_deref())?;
    if !web.tls {
        return Ok(None);
    }
    if let (Some(cert), Some(key)) = (&web.tls_cert, &web.tls_key) {
        return Ok(Some((PathBuf::from(cert), PathBuf::from(key))));
    }
    let dir = token_file
        .parent()
        .map(|p| p.join("web-tls"))
        .unwrap_or_else(|| PathBuf::from("/var/lib/sentinel/web-tls"));
    let cert = dir.join("cert.pem");
    let key = dir.join("key.pem");
    let cn = system::current_hostname();
    let mut sans = vec!["127.0.0.1".to_string()];
    if !addr.ip().is_unspecified() {
        sans.push(addr.ip().to_string());
    }
    system::ensure_self_signed_cert(&cert, &key, &cn, &sans)?;
    Ok(Some((cert, key)))
}

/// How often a running listener renews its certificate. The automatic one is
/// renewed 30 days before it expires, so twice a day leaves ample margin for a
/// box that is never restarted.
const TLS_RENEW_INTERVAL: std::time::Duration = std::time::Duration::from_secs(12 * 3600);

/// Keep serving a current certificate without a restart: on SIGHUP (the
/// unit's reload, after `sentinel api --renew-tls` has renewed the files) and
/// every [`TLS_RENEW_INTERVAL`], renew it exactly as a start would (the
/// automatic one keeps its key; an operator's is only re-read) and swap it
/// into the listener. A changed public key is not swapped in: the pin this
/// process hands to config-sync peers would then be wrong, so that needs a
/// restart.
fn spawn_tls_renewal(
    tls: axum_server::tls_rustls::RustlsConfig,
    config: PathBuf,
    token_file: PathBuf,
    addr: SocketAddr,
    pin: Option<String>,
    mut hangups: tokio::signal::unix::Signal,
) {
    tokio::spawn(async move {
        let mut every = tokio::time::interval(TLS_RENEW_INTERVAL);
        every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // The first tick is immediate, and the start just renewed.
        every.tick().await;
        loop {
            tokio::select! {
                _ = every.tick() => {}
                Some(()) = hangups.recv() => {}
            }
            if let Err(error) = renew_tls(&tls, &config, &token_file, addr, pin.as_deref()).await {
                eprintln!("warning: management TLS renewal: {error:#}");
            }
        }
    });
}

/// `sentinel api --renew-tls`, the unit's ExecReload: renew the certificate
/// files the way the listener's start does, and fail the reload when that
/// fails, so `systemctl reload sentinel-api` reports it. The running listener
/// swaps the result in on the SIGHUP that follows.
pub fn renew_tls_files(listen: &str, config: &Path, token_file: &Path) -> Result<()> {
    let config = std::path::absolute(config).context("resolving the configuration path")?;
    let token_file = std::path::absolute(token_file).context("resolving the token path")?;
    let addr: SocketAddr = listen
        .parse()
        .with_context(|| format!("parsing --listen {listen:?} (want host:port)"))?;
    match resolve_web_tls(&config, &token_file, &addr)? {
        Some((cert, _)) => eprintln!(
            "management TLS certificate {} is current (sha256//{})",
            cert.display(),
            system::cert_pubkey_pin(&cert)?
        ),
        None => eprintln!("management TLS is off; nothing to renew"),
    }
    Ok(())
}

async fn renew_tls(
    tls: &axum_server::tls_rustls::RustlsConfig,
    config: &Path,
    token_file: &Path,
    addr: SocketAddr,
    pin: Option<&str>,
) -> Result<()> {
    let (config, token_file) = (config.to_path_buf(), token_file.to_path_buf());
    let resolved =
        tokio::task::spawn_blocking(move || resolve_web_tls(&config, &token_file, &addr))
            .await
            .context("renewing the management TLS certificate")??;
    // TLS switched off since this listener started: the reconcile that did it
    // restarts the API.
    let Some((cert, key)) = resolved else {
        return Ok(());
    };
    let current = system::cert_pubkey_pin(&cert)?;
    anyhow::ensure!(
        pin == Some(current.as_str()),
        "the certificate's public key changed; restart sentinel-api to serve the new identity"
    );
    tls.reload_from_pem_file(&cert, &key)
        .await
        .context("loading the renewed management TLS certificate")
}

/// A running-only CLI commit must not start its new listener using the old
/// saved TLS settings. Reconciliation publishes this exact descriptor before
/// starting the API. Standalone/off-box servers still read their config path.
fn web_settings(config: &Path, listener: Option<&Path>) -> Result<crate::config::WebConsole> {
    if let Some(path) = listener {
        let text =
            system::read_owned_file(path)?.context("runtime API listener settings missing")?;
        return serde_json::from_str(&text).context("invalid runtime API listener settings");
    }
    // Lenient boot/off-box fallback remains encrypted by default.
    Ok(Appliance::load_lenient(config)
        .map(|a| a.services.web)
        .unwrap_or_default())
}

/// Install the ring crypto provider as the process default. rustls 0.23 requires
/// a default provider before a server config can be built; ring is the one
/// already in the dependency tree, and a repeat install is a harmless no-op.
pub(crate) fn install_crypto_provider() {
    // rustls 0.23.48 deprecates the ring provider for lacking post-quantum key
    // exchange; ring stays until aws-lc-rs is decided on separately.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Build the API router. `/api/v1/health` is unauthenticated; everything else sits
/// behind the bearer-token middleware.
pub fn router(state: Arc<ApiState>) -> Router {
    let protected = Router::new()
        .route("/api/v1/config", get(get_config).put(put_config))
        .route(
            "/api/v1/config/document",
            get(get_config_document).post(post_config_document),
        )
        .route("/api/v1/config/transaction", get(get_transaction))
        .route("/api/v1/config/confirm", post(post_confirm))
        .route("/api/v1/config/revert", post(post_revert))
        .route("/api/v1/config/recovery/accept", post(post_accept_current))
        .route("/api/v1/ha/enrollment", get(ha_enrollment))
        .route("/api/v1/ha/pair", post(ha_pair))
        // A config-sync peer is not a second administrator: its credential
        // reaches only this route and `ha/pair` besides reads ([`peer_may`]),
        // and its document is shared policy, merged with the receiver's local
        // identity and management trust before it reaches the apply path.
        // It still sets the shared firewall, NAT and routing policy — that is
        // what synchronization is for (see SECURITY.md).
        .route("/api/v1/config-sync", axum::routing::put(put_config_sync))
        .route("/api/v1/status", get(get_status))
        .route("/api/v1/system/health", get(get_system_health))
        .route("/api/v1/system/updates", get(get_updates))
        .route("/api/v1/system/updates/jobs/:id", get(get_update_job))
        .route(
            "/api/v1/system/updates/check",
            post(post_update_check).layer(axum::extract::DefaultBodyLimit::max(4096)),
        )
        .route(
            "/api/v1/system/updates/stage",
            post(post_update_stage).layer(axum::extract::DefaultBodyLimit::max(4096)),
        )
        .route("/api/v1/telemetry", get(get_telemetry))
        .route("/api/v1/telemetry/snapshot", get(get_telemetry_snapshot))
        .route("/api/v1/show/*path", get(get_show))
        .route("/api/v1/rule-hits", get(get_rule_hits))
        .route("/api/v1/trace", get(get_trace))
        .route("/api/v1/metrics", get(get_metrics_list))
        .route("/api/v1/metrics/:resolution/:series", get(get_metrics))
        // The Prometheus scrape target, at the conventional `/metrics`. Same
        // data as the JSON endpoints above, in text exposition format, behind the
        // same bearer auth (it is part of this protected sub-router).
        .route("/metrics", get(get_metrics_prometheus))
        .route("/api/v1/configure", post(post_configure))
        .route("/api/v1/clear/*path", post(post_clear))
        .route("/api/v1/capture", post(post_capture))
        // What the appliance can tell you about a value you are typing. The
        // console never reaches outside itself; it asks here, and this asks the
        // world — which is why a page served on an isolated network still works.
        .route("/api/v1/lookup/:kind/:value", get(get_lookup))
        // …and what the appliance can tell you about itself. A timezone or a
        // keymap is a closed set this box knows and this binary deliberately
        // does not, so the picker for one is filled from here.
        .route("/api/v1/choices/:kind", get(get_choices))
        .route("/api/v1/stack", get(get_stack))
        .route("/api/v1/stack/:member/show/*path", get(get_stack_show))
        .route("/api/v1/stack/:member/telemetry", get(get_stack_telemetry))
        .route("/api/v1/stack/:member/system/health", get(get_stack_health))
        // A request body must arrive within its deadline (CTRL-05). Inside
        // the token check, so only an authenticated caller is buffered.
        .route_layer(middleware::from_fn_with_state(
            crate::api_listener::AUTHENTICATED_BODY,
            crate::api_listener::bounded_body,
        ))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_token));
    Router::new()
        .route("/api/v1/health", get(health))
        .route("/api/v1/ha/proof/:nonce", get(ha_proof))
        // The surface as a document. Open like `health`: a client has to read
        // it before it can know how to sign in, and it names no secret.
        .route("/api/v1/openapi.json", get(get_openapi))
        // Signing in cannot require being signed in. The account's password is
        // checked here and a new session's token is handed back.
        .route(
            "/api/v1/login",
            post(post_login).layer(middleware::from_fn_with_state(
                crate::api_listener::SIGN_IN_BODY,
                crate::api_listener::bounded_body,
            )),
        )
        // Signing out is open to every session, read-only ones included, so it
        // sits outside the middleware that refuses a read-only caller every
        // POST; the handler resolves the bearer itself, and a bearer that is
        // not a session ends nothing.
        .route("/api/v1/sign-out", post(post_sign_out))
        // The console itself is markup with no data in it, and a sign-in page
        // that needs a token to reach is not a sign-in page. Everything it then
        // fetches goes through the middleware above like any other client.
        .route("/", get(console))
        .route("/ui", get(console))
        .route("/favicon.ico", get(favicon))
        .merge(protected)
        .with_state(state)
        // Outermost, so every answer carries the headers — the console, every
        // API response, a 401 from the token middleware and a 404 alike.
        .layer(middleware::from_fn(security_headers))
}

/// `GET /favicon.ico` — the tab icon (see [`crate::webui::FAVICON_PNG`]).
async fn favicon() -> impl axum::response::IntoResponse {
    (
        [
            (axum::http::header::CONTENT_TYPE, "image/png"),
            (axum::http::header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        crate::webui::FAVICON_PNG,
    )
}

/// `GET /` — the web console (roadmap C12).
async fn console() -> Response {
    (
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        console_page().html.clone(),
    )
        .into_response()
}

/// The console page and the Content-Security-Policy that admits exactly it.
struct ConsolePage {
    html: String,
    csp: String,
}

/// Built once: the page is a constant of this binary, and so is the policy.
fn console_page() -> &'static ConsolePage {
    static PAGE: OnceLock<ConsolePage> = OnceLock::new();
    PAGE.get_or_init(|| {
        let html = crate::webui::page();
        let csp = console_csp(&html);
        ConsolePage { html, csp }
    })
}

/// The policy for every response that is not the console page: nothing loads,
/// nothing frames it. A JSON body opened directly in a browser is still a
/// document, and this keeps it an inert one.
const API_CSP: &str =
    "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// A Content-Security-Policy that allows the console's own inline code and
/// nothing else.
///
/// The console is one self-contained document — on an isolated network there
/// is nowhere else to fetch a script or stylesheet from — so its code is inline,
/// and `'self'` would admit none of it. Rather than `'unsafe-inline'`, which
/// would admit an injected `<script>` as readily as ours, every inline script
/// and style block is admitted by its SHA-256, computed from the page this
/// binary actually serves: a page edit changes its hash and the policy with it.
///
/// The markup's static `style="…"` attributes need `'unsafe-hashes'` plus their
/// own hashes; that admits those exact declarations and nothing else (a style
/// attribute cannot run code). Styles set from script go through the CSSOM,
/// which a policy does not govern. There are no inline event handlers and no
/// `javascript:` URLs in the markup — a test pins that — so `script-src` needs
/// no such allowance.
fn console_csp(html: &str) -> String {
    let inline = inline_sources(html);
    let hashes = |items: &[&str]| {
        let mut out: Vec<String> = items
            .iter()
            .map(|item| {
                let digest = ring::digest::digest(&ring::digest::SHA256, item.as_bytes());
                format!(
                    "'sha256-{}'",
                    base64::engine::general_purpose::STANDARD.encode(digest.as_ref())
                )
            })
            .collect();
        out.sort();
        out.dedup();
        out.join(" ")
    };
    format!(
        "default-src 'none'; script-src {}; style-src {} 'unsafe-hashes' {}; \
         img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; \
         frame-ancestors 'none'",
        hashes(&inline.scripts),
        hashes(&inline.styles),
        hashes(&inline.style_attributes),
    )
}

/// The inline code of a page: the bodies of its `<script>` and `<style>`
/// elements and the values of its `style="…"` attributes, exactly as a browser
/// hashes them.
#[derive(Default)]
struct InlineSources<'a> {
    scripts: Vec<&'a str>,
    styles: Vec<&'a str>,
    style_attributes: Vec<&'a str>,
}

fn inline_sources(html: &str) -> InlineSources<'_> {
    let mut found = InlineSources::default();
    let mut rest = html;
    loop {
        let next = ["<script", "<style", " style=\""]
            .into_iter()
            .filter_map(|marker| rest.find(marker).map(|at| (at, marker)))
            .min();
        let Some((at, marker)) = next else {
            return found;
        };
        if marker == " style=\"" {
            let value = &rest[at + marker.len()..];
            let Some(end) = value.find('"') else {
                return found;
            };
            found.style_attributes.push(&value[..end]);
            rest = &value[end + 1..];
            continue;
        }
        // An element: its body runs from the end of the opening tag to the
        // first closing tag, which is also where the HTML parser ends it.
        let close = if marker == "<script" {
            "</script>"
        } else {
            "</style>"
        };
        let Some(open_end) = rest[at..].find('>') else {
            return found;
        };
        let body = &rest[at + open_end + 1..];
        let Some(end) = body.find(close) else {
            return found;
        };
        if marker == "<script" {
            found.scripts.push(&body[..end]);
        } else {
            found.styles.push(&body[..end]);
        }
        rest = &body[end + close.len()..];
    }
}

/// The browser-facing headers every response carries.
///
/// The console holds a bearer token for the whole appliance, so it must not be
/// framed by another page (clickjacking an Apply), a body must not be sniffed
/// into something executable, the address bar must not leak through a
/// `Referer`, and an authenticated answer — a configuration, a token — must not
/// sit in a browser or proxy cache after the operator signs out. A handler that
/// chose its own caching (the favicon) keeps it; everything else is
/// `no-store`.
async fn security_headers(req: Request, next: Next) -> Response {
    let mut response = next.run(req).await;
    let html = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("text/html"));
    let csp = if html {
        console_page().csp.as_str()
    } else {
        API_CSP
    };
    let headers = response.headers_mut();
    // A policy that cannot be a header value falls back to the strictest one:
    // a console that will not run is a bug to fix, an unprotected one is not.
    let csp = header::HeaderValue::from_str(csp)
        .unwrap_or_else(|_| header::HeaderValue::from_static(API_CSP));
    headers.insert(header::CONTENT_SECURITY_POLICY, csp);
    headers.insert(
        header::X_FRAME_OPTIONS,
        header::HeaderValue::from_static("DENY"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        header::HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        header::HeaderValue::from_static("no-referrer"),
    );
    // CTRL-29: once a browser has reached the console over HTTPS it must not
    // be talked down to plaintext by somebody on the path. Browsers ignore
    // this header over plaintext and over a connection with certificate
    // errors, so a self-signed console the operator clicked through is not
    // pinned by it; `includeSubDomains` is left out because the appliance's
    // name may sit inside a domain the operator does not own.
    headers.insert(
        header::STRICT_TRANSPORT_SECURITY,
        header::HeaderValue::from_static("max-age=31536000"),
    );
    if !headers.contains_key(header::CACHE_CONTROL) {
        headers.insert(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static("no-store"),
        );
    }
    response
}

// ---- middleware ----------------------------------------------------------

/// Reject any request whose `Authorization: Bearer <token>` does not match the
/// configured token. The comparison is constant-time so a wrong token leaks no
/// timing signal about how many bytes were right.
///
/// Wrong bearers are counted per source (CTRL-01): once a source has
/// presented [`crate::api_throttle::BEARER_FAILURES`] invalid ones, its
/// further invalid ones get 429. A **valid** credential is never refused for
/// its source's failures — a flood from a shared NAT, or a table of locked
/// addresses, must not lock out the operator or the HA peer — with one
/// exception: the peer credential while the configured secret is weak. Such a
/// secret is guessable online, so a locked source cannot keep trying it; the
/// strong secrets admission requires and the 256-bit session and machine
/// tokens are not. A request with no peer address (an in-process caller), or
/// no bearer at all, is not counted.
async fn require_token(
    State(state): State<Arc<ApiState>>,
    mut req: Request,
    next: Next,
) -> Response {
    let source = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| crate::api_throttle::source(ci.0.ip()));
    let provided = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    let Some(token) = provided else {
        return unauthorised();
    };
    let Some(caller) = resolve_caller(&state, token) else {
        return bearer_failure(source);
    };
    if caller.credential == Credential::Peer
        && let Some(source) = &source
        && peer_secret_is_weak(&state)
        && let Err(refusal) = crate::api_throttle::tables().bearer_failures.check(source)
    {
        return too_many(
            &refusal,
            "too many failed authentications from your address; try again later".into(),
        )
        .into_response();
    }
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    // A read-only caller may read anything and change nothing. The split is by
    // **method**, not by path: every endpoint that changes something is a POST
    // or a PUT, and enumerating paths instead would leave the next endpoint
    // added silently writable by everyone. The peer is the one exception, and
    // it is an allow-list, so a new endpoint is closed to it by default.
    let allowed = match caller.credential {
        Credential::Peer => peer_may(&method, &path),
        Credential::Machine | Credential::Session => {
            caller.permission.may_write() || method == axum::http::Method::GET
        }
    };
    if !allowed {
        let error = match caller.credential {
            Credential::Peer => "the config-sync credential may read, push config-sync and \
                                 complete HA pairing, nothing else"
                .to_string(),
            _ => format!(
                "{} is read-only",
                caller.user.as_deref().unwrap_or("this token"),
            ),
        };
        return (StatusCode::FORBIDDEN, Json(json!({ "error": error }))).into_response();
    }
    note_machine_use(caller.credential, source, &method, &path);
    // Handlers get to know who is asking. A console that has been reloaded
    // holds a token and nothing else — it has to be able to ask the appliance
    // whose it is, or it cannot say who is signed in or what they may do.
    req.extensions_mut().insert(caller);
    next.run(req).await
}

/// What the config-sync credential may do besides reading (CTRL-09): push a
/// configuration and complete a pairing. Everything an HA peer calls — the
/// stack view's `status`, `show`, `telemetry/snapshot` and `system/health`,
/// enrollment's `GET /api/v1/ha/enrollment` — is a read. A peer can no longer
/// `PUT /api/v1/config`, post `configure` lines, stage updates or end
/// commit-confirm windows; those are an administrator's.
fn peer_may(method: &axum::http::Method, path: &str) -> bool {
    use axum::http::Method;
    *method == Method::GET
        || (*method == Method::PUT && path == "/api/v1/config-sync")
        || (*method == Method::POST && path == "/api/v1/ha/pair")
}

/// Write one journal line when the machine token or the peer credential is
/// used (CTRL-01, CTRL-07): those bearers have no account behind them, so the
/// journal is the only record of who used them. Every change is logged; a read
/// is logged once per source and credential every ten minutes, because the
/// stack view polls its peer every few seconds.
fn note_machine_use(
    credential: Credential,
    source: Option<std::net::IpAddr>,
    method: &axum::http::Method,
    path: &str,
) {
    const QUIET: std::time::Duration = std::time::Duration::from_secs(600);
    let kind = match credential {
        Credential::Machine => "machine token",
        Credential::Peer => "config-sync credential",
        Credential::Session => return,
    };
    let from = source.map_or_else(|| "a local caller".to_string(), |ip| ip.to_string());
    if *method != axum::http::Method::GET {
        eprintln!("api: {kind} used from {from}: {method} {path}");
        return;
    }
    static SEEN: OnceLock<std::sync::Mutex<HashMap<(&'static str, String), std::time::Instant>>> =
        OnceLock::new();
    let mut seen = SEEN
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let key = (kind, from.clone());
    if seen.get(&key).is_some_and(|at| at.elapsed() < QUIET) {
        return;
    }
    if seen.len() >= 1024 {
        seen.retain(|_, at| at.elapsed() < QUIET);
    }
    seen.insert(key, std::time::Instant::now());
    eprintln!(
        "api: {kind} used from {from} (reads; further reads from there are not logged for ten minutes): {method} {path}"
    );
}

/// The 401 every failed authentication gets, worded the same way whether the
/// token was absent, malformed or simply wrong — a different message per case
/// tells an attacker which half they got right.
fn unauthorised() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({ "error": "missing or invalid bearer token" })),
    )
        .into_response()
}

/// Resolve a presented token to who is asking and what they may do.
///
/// The **machine token** is full access and has no account behind it: what an
/// operator on the box uses before any account exists. It is not a session
/// and never expires; it is rotated, not signed out. The **config-sync
/// secret** is the peer's credential ([`Credential::Peer`]), checked first: a
/// machine token file that still holds the secret (written by an earlier
/// release, until the next apply mints a new one) must not make the shared
/// secret full access. Everything else is a signed-in session (see
/// [`crate::api_session`]), which resolves only while it is inside its time
/// limits and the configuration still grants what it was opened with.
pub fn resolve_caller(state: &ApiState, presented: &str) -> Option<Caller> {
    resolve_caller_at(state, presented, crate::aaa::unix_now())
}

/// [`resolve_caller`] at a given Unix time, so a test can stand on either side
/// of a session's expiry without waiting for it.
fn resolve_caller_at(state: &ApiState, presented: &str, now: u64) -> Option<Caller> {
    use crate::config::Permission;
    // An empty bearer never authenticates anything. `ct_eq(b"", b"")` is `true`,
    // so an empty presented token would match an empty configured token —
    // turning `Authorization: Bearer ` into full access. Refuse it before any
    // comparison.
    if presented.is_empty() {
        return None;
    }
    let machine =
        machine_token(state).is_ok_and(|token| ct_eq(presented.as_bytes(), token.as_bytes()));
    // The configuration is read even for the machine token, to tell it from
    // the peer secret; a configuration that cannot be read never locks the
    // machine token out, it only means there is no peer credential.
    let appliance = state.appliance().ok();
    if appliance
        .as_ref()
        .and_then(peer_secret)
        .is_some_and(|secret| ct_eq(presented.as_bytes(), secret.as_bytes()))
    {
        return Some(Caller {
            user: None,
            permission: Permission::ReadOnly,
            credential: Credential::Peer,
        });
    }
    if machine {
        return Some(Caller {
            user: None,
            permission: Permission::ReadWrite,
            credential: Credential::Machine,
        });
    }
    let (user, permission) =
        crate::api_session::resolve(&state.tokens_dir, appliance.as_ref()?, presented, now)?;
    Some(Caller {
        user: Some(user),
        permission,
        credential: Credential::Session,
    })
}

/// Whether the configured config-sync secret is one admission would refuse.
fn peer_secret_is_weak(state: &ApiState) -> bool {
    state
        .appliance()
        .ok()
        .as_ref()
        .and_then(peer_secret)
        .is_some_and(|secret| crate::config::sync_secret_weakness(secret).is_some())
}

/// The peer credential `a` configures: its non-empty config-sync secret.
fn peer_secret(a: &Appliance) -> Option<&str> {
    a.system
        .config_sync
        .secret
        .as_deref()
        .filter(|s| !s.is_empty())
}

/// Remove every session that has expired or that the configuration no longer
/// grants — run at startup and after every change that is saved, so a revoked
/// session leaves the disk at the moment of the change and not only at its
/// next use.
///
/// Nothing is minted here any more: a session exists because somebody signed
/// in, not because an account is configured. That is also what lets a
/// directory account — which the configuration does not list — keep the
/// session it signed in with.
pub fn sync_user_tokens(state: &ApiState) -> Result<()> {
    let appliance = state.appliance()?;
    crate::api_session::sweep(&state.tokens_dir, &appliance, crate::aaa::unix_now())
}

#[cfg(test)]
#[path = "api_accounts_tests.rs"]
mod accounts_tests;

// ---- handlers ------------------------------------------------------------

/// `GET /api/v1/rule-hits` — what each accept rule is currently carrying.
///
/// Attribution rather than a hardware counter, and the reply says so: a rule
/// that drops leaves no flow behind, so only accept rules can be counted this
/// way and a console that implied otherwise would invite somebody to delete a
/// drop rule that is doing its job.
async fn get_rule_hits(State(state): State<Arc<ApiState>>) -> Result<Json<Value>, ApiError> {
    let appliance = state
        .appliance()
        .map_err(|e| ApiError::internal(anyhow!("reading the configuration: {e}")))?;
    let cfg = crate::compile::compile(&appliance);
    let table = crate::velstra::query("flows --limit 0")
        .or_else(|_| crate::velstra::query("flows"))
        .unwrap_or_default();
    let flows = crate::compile::parse_flows(&table);
    let hits = crate::compile::attribute(&cfg, &flows);
    Ok(Json(json!({
        "counts_only": "accept",
        "flows": flows.len(),
        "answered": !table.trim().is_empty(),
        "rules": hits
            .into_iter()
            .map(|(name, h)| json!({ "name": name, "flows": h.flows, "packets": h.packets }))
            .collect::<Vec<_>>(),
    })))
}

/// `GET /api/v1/trace?in=lan0&proto=tcp&src=10.0.0.5&dst=10.9.0.10&port=22` —
/// where would this packet go, and which rule decides it.
///
/// A walk over the saved configuration, not a capture: nothing is sent and
/// nothing on the box is touched, which is why it is a GET. The same answer
/// `sentinel trace` prints, as JSON — see [`crate::trace`] for what it can and
/// cannot know.
async fn get_trace(
    State(state): State<Arc<ApiState>>,
    axum::extract::Query(query): axum::extract::Query<crate::trace::Query>,
) -> Result<Json<crate::trace::Trace>, ApiError> {
    let appliance = state
        .appliance()
        .map_err(|e| ApiError::internal(anyhow!("reading the configuration: {e}")))?;
    // The API serves the box's own configuration, so `to firewall` is judged
    // against what the box holds live, as the data plane does (DP-16).
    let held = if state.config_path == std::path::Path::new(crate::session::DEFAULT_CONFIG) {
        tokio::task::spawn_blocking(crate::network_reconcile::held_addresses)
            .await
            .map_err(|e| ApiError::internal(anyhow!("reading live addresses: {e}")))?
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let answer =
        crate::trace::trace_holding(&appliance, &query, &held).map_err(ApiError::bad_request)?;
    Ok(Json(answer))
}

/// Per-rule hit counters as `(name, flows, packets)`, the same attribution the
/// JSON `/api/v1/rule-hits` reports — factored out so the Prometheus adapter and
/// the JSON endpoint can never disagree about the numbers.
fn rule_hit_counts(config_path: &Path) -> Vec<(String, u64, u64)> {
    let Ok(appliance) = Appliance::load_own(config_path) else {
        return Vec::new();
    };
    let cfg = crate::compile::compile(&appliance);
    let table = crate::velstra::query("flows --limit 0")
        .or_else(|_| crate::velstra::query("flows"))
        .unwrap_or_default();
    let flows = crate::compile::parse_flows(&table);
    crate::compile::attribute(&cfg, &flows)
        .into_iter()
        .map(|(name, h)| (name, h.flows, h.packets))
        .collect()
}

/// `GET /metrics` — the live counters in Prometheus text exposition format.
///
/// Behind the same bearer-token auth as every other endpoint (it sits in the
/// protected router), so a scraper presents the account/machine token like any
/// other client. This is a **format adapter**: it exposes the exact numbers the
/// JSON endpoints do — per-interface byte counters, per-rule hit counters and the
/// session gauge — as raw running totals, letting the scraper do its own rate
/// maths. See [`crate::metrics::prometheus_exposition`].
async fn get_metrics_prometheus(State(state): State<Arc<ApiState>>) -> Response {
    let ifaces = crate::metrics::interface_counters().unwrap_or_default();
    let hits = rule_hit_counts(&state.config_path);
    let sessions = crate::metrics::session_count();
    let body = crate::metrics::prometheus_exposition(&ifaces, &hits, sessions);
    (
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
        .into_response()
}

/// `GET /api/v1/metrics` — which series are being kept.
async fn get_metrics_list() -> Result<Json<Value>, ApiError> {
    let root = crate::metrics::dir();
    let root = root.as_path();
    Ok(Json(json!({
        "series": crate::metrics::series(root),
        "resolutions": crate::metrics::RESOLUTIONS
            .iter()
            .map(|r| json!({ "name": r.name, "step": r.step, "keep": r.keep }))
            .collect::<Vec<_>>(),
    })))
}

/// `GET /api/v1/metrics/<resolution>/<series>` — the samples, already turned
/// into what a chart wants.
///
/// The rate is derived here rather than in the browser so both the console and
/// `show history` answer the same question the same way — and so a counter
/// reset is a gap in one place instead of two.
async fn get_metrics(
    axum::extract::Path((resolution, series)): axum::extract::Path<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    let root = crate::metrics::dir();
    let root = root.as_path();
    let Some(res) = crate::metrics::resolution(&resolution) else {
        return Err(ApiError::bad_request(anyhow!(
            "no such resolution {resolution:?}"
        )));
    };
    let samples = crate::metrics::read(root, &series, res)
        .map_err(|e| ApiError::internal(anyhow!("reading the history: {e}")))?;
    // A gauge is a level and a counter is a total; deriving a rate from a level
    // would draw the change in the number of sessions, which nobody wants.
    let points: Vec<Value> = if series.starts_with("gauge.") {
        samples
            .iter()
            .map(|s| json!({ "at": s.at, "value": s.value }))
            .collect()
    } else {
        crate::metrics::rates(&samples, res.step * 3)
            .into_iter()
            .map(|(at, rate)| json!({ "at": at, "value": rate }))
            .collect()
    };
    Ok(Json(json!({
        "series": series,
        "resolution": res.name,
        "step": res.step,
        "points": points,
    })))
}

/// `POST /api/v1/login` — a username and a password (and the one-time code, for
/// an account that has one) for a session token.
///
/// Until this existed the console asked for a bearer token, which meant that in
/// practice one shared secret was passed around: there was no way to sign in
/// *as* somebody, so accounts and permission groups existed on the box and
/// nowhere else. This is the missing half — the password is checked against the
/// account's stored hash, and what comes back is a new session's token, with
/// its group's permission.
///
/// **A shell account is not automatically a management account.** Ordinary
/// ungrouped accounts get no API grant; the explicitly configured, ungrouped
/// bootstrap `admin` retains its recovery administrator grant.
///
/// Attempts are budgeted three ways (see [`crate::api_throttle`]): ten per
/// origin over all accounts, ten per (account, origin), and a hundred per
/// account from origins that never signed it in. Each refuses even correct
/// credentials while exhausted. Guessing `admin` from one place therefore
/// locks that place, not the account: the administrator's own workstation —
/// an origin that signed `admin` in before — keeps its own budget even while a
/// distributed guess has exhausted the new-origins one. A good sign-in clears
/// the origin's and the pair's counts. All of it is in memory, so an API
/// restart clears it too.
///
/// Attempts are counted when they are *let through*, not when they have
/// failed. Counting afterwards let a burst of parallel guesses all pass the
/// check before the first of them had finished hashing; counting first means
/// the threshold bounds the password checks one address can cause, however
/// many it sends at once.
///
/// The peer address comes from `ConnectInfo`, which the server wires in via
/// `into_make_service_with_connect_info`. When it is absent (an in-process
/// test, or a transport with no peer address) the per-origin limiter is
/// skipped and the account is counted against one unknown origin.
async fn post_login(
    State(state): State<Arc<ApiState>>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    Json(body): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    let tables = crate::api_throttle::tables();
    let peer_ip = connect_info.map(|ci| crate::api_throttle::source(ci.0.ip()));
    let username = body
        .get("username")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .trim()
        .to_string();
    let password = body
        .get("password")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    let code = body
        .get("code")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    if !valid_account_name(&username)
        || password.is_empty()
        || password.len() > 4096
        || code.len() > 64
    {
        return Err(ApiError::bad_request(anyhow!(
            "use a valid username (at most 32 characters), a password of at most 4096 bytes and a valid one-time code"
        )));
    }
    let origin = peer_ip.unwrap_or(crate::api_throttle::UNKNOWN_SOURCE);
    // A locked address is refused up front — cheaply, before the password hash
    // that a guesser is really trying to spend the box's CPU on — and an
    // address that is let through has already spent one of its attempts. The
    // one exception is the shared overflow budget of a table full of locked
    // addresses: an origin that signed this account in before is not turned
    // away because strangers exhausted it (its own pair budget still applies).
    if let Some(ip) = peer_ip {
        match tables.sign_in_sources.count(&ip) {
            Ok(_) => {}
            Err(crate::api_throttle::Refusal::Busy(_))
                if tables.sign_in.is_trusted(&username, ip) => {}
            Err(refusal) => {
                return Err(too_many(
                    &refusal,
                    "too many sign-in attempts from your address; try again later".into(),
                ));
            }
        }
    }
    let attempts = tables
        .sign_in
        .begin(&username, origin)
        .map_err(|refusal| match refusal {
            crate::api_throttle::SignInRefusal::Origin(r) => too_many(
                &r,
                "too many sign-in attempts for this account from your address; try again later"
                    .into(),
            ),
            crate::api_throttle::SignInRefusal::NewOrigins(r) => too_many(
                &r,
                "too many sign-in attempts for this account from new addresses; sign in from an \
                 address that signed this account in before, or try again later"
                    .into(),
            ),
        })?;
    // Guessing costs time whether or not the account exists, so a wrong username
    // and a wrong password look the same from outside. The delay is AWAITED, not
    // slept on a thread: earlier it was a blocking sleep inside `spawn_blocking`,
    // so a couple of hundred concurrent guesses pinned every blocking thread (up
    // to 2 s each) and the API — and the console behind it — went dark.
    tokio::time::sleep(attempt_delay(attempts)).await;

    let state = state.clone();
    let account = username.clone();
    // Off the runtime: hashing is deliberately slow, and a login must not stall
    // the executor that is serving everybody else.
    let outcome = tokio::task::spawn_blocking(move || sign_in(&state, &username, &password, &code))
        .await
        .map_err(|e| ApiError::internal(anyhow!("login task: {e}")))?;
    match outcome {
        Ok(session) => {
            // A good sign-in clears the address and the pair, and trusts the
            // origin for this account: an operator who mistyped twice and then
            // got it right is not one attempt away from a lockout.
            if let Some(ip) = peer_ip {
                tables.sign_in_sources.forget(&ip);
            }
            tables.sign_in.succeeded(&account, origin);
            Ok(Json(session))
        }
        // The failure was already counted when the attempt was let through.
        Err(refusal) => Err(refusal),
    }
}

/// `POST /api/v1/sign-out` — end the session the bearer names.
///
/// Answers 200 when a session was ended. The machine token is not a session —
/// it is rotated, not signed out — and saying so beats a 204 that would let a
/// script believe it had withdrawn a credential that still works. Anything
/// else is the same 401 every unknown bearer gets.
async fn post_sign_out(
    State(state): State<Arc<ApiState>>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    headers: axum::http::HeaderMap,
) -> Response {
    let source = connect_info.map(|ci| crate::api_throttle::source(ci.0.ip()));
    let Some(presented) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|v| !v.is_empty())
        .map(str::to_string)
    else {
        return unauthorised();
    };
    let outcome = tokio::task::spawn_blocking(move || {
        crate::api_session::close(&state.tokens_dir, &presented)
    })
    .await;
    match outcome {
        Ok(true) => Json(json!({ "signed_out": true })).into_response(),
        // Anything that is not a session — the machine token and the peer
        // credential included — gets the one refusal every unknown bearer
        // gets, and counts as a failed authentication. A distinct answer for
        // "valid, but not a session" made this unthrottled route a guessing
        // oracle for the config-sync secret (CTRL-01).
        Ok(false) => bearer_failure(source),
        Err(e) => ApiError::internal(anyhow!("sign-out task: {e}")).into_response(),
    }
}

/// The answer to a bearer that authenticated nothing: 429 when its source has
/// used up [`crate::api_throttle::BEARER_FAILURES`], else the uniform 401 —
/// counted either way. Only a *failed* bearer is ever throttled here; a valid
/// one is never refused for its source's failures (see [`require_token`]).
fn bearer_failure(source: Option<std::net::IpAddr>) -> Response {
    let Some(source) = source else {
        return unauthorised();
    };
    let failures = &crate::api_throttle::tables().bearer_failures;
    match failures.count(&source) {
        Ok(_) => unauthorised(),
        Err(refusal) => too_many(
            &refusal,
            "too many failed authentications from your address; try again later".into(),
        )
        .into_response(),
    }
}

/// What consulting the configured servers concluded, when one of them answered.
///
/// A rejection carries which protocol's server said no, so the refusal can name
/// it — with three kinds of server configurable, "not accepted" alone sends an
/// operator diffing three configs to find the one that decided.
enum Consulted {
    Accepted,
    RejectedBy(&'static str),
}

/// Whatever answers for accounts the local configuration cannot decide.
trait Authenticator: Send + Sync {
    fn consult(
        &self,
        aaa: &crate::config::Aaa,
        hostname: &str,
        username: &str,
        password: &str,
    ) -> Result<Consulted, ApiError>;
}

/// The servers `[system.aaa]` names, asked in [`ask_the_directory`]'s order.
struct ConfiguredServers;

impl Authenticator for ConfiguredServers {
    fn consult(
        &self,
        aaa: &crate::config::Aaa,
        hostname: &str,
        username: &str,
        password: &str,
    ) -> Result<Consulted, ApiError> {
        ask_the_directory(aaa, hostname, username, password)
    }
}

/// Ask each configured server in turn, and say whether one of them accepted.
///
/// The order is RADIUS, then LDAP, then TACACS+ — fixed, like local-first, so
/// nobody has to reverse-engineer a precedence from a config file. The
/// distinction that matters: a server that **rejects** has answered, and no
/// other server is asked — a directory saying no is a decision. A server that
/// cannot be reached has not answered, so the next one is tried, and if none
/// answers at all that is an error rather than a refusal. Treating an
/// unreachable directory as a wrong password locks everybody out at exactly the
/// moment the network is already broken.
fn ask_the_directory(
    aaa: &crate::config::Aaa,
    hostname: &str,
    username: &str,
    password: &str,
) -> Result<Consulted, ApiError> {
    let mut last: Option<String> = None;
    for server in &aaa.radius {
        let timeout = std::time::Duration::from_secs(server.timeout.unwrap_or(3) as u64);
        match crate::aaa::radius_authenticate(
            &server.server,
            server.port.unwrap_or(1812),
            &server.secret,
            username,
            password,
            timeout,
            hostname,
        ) {
            Ok(true) => return Ok(Consulted::Accepted),
            Ok(false) => return Ok(Consulted::RejectedBy("RADIUS")),
            Err(e) => {
                eprintln!(
                    "warning: RADIUS server {} did not answer: {e}",
                    server.server
                );
                last = Some(e.to_string());
            }
        }
    }
    for d in &aaa.ldap {
        match crate::aaa::ldap_authenticate(
            &d.server,
            d.port,
            d.tls.as_deref().unwrap_or("ldaps"),
            &d.base_dn,
            d.user_attribute.as_deref().unwrap_or("uid"),
            username,
            password,
            d.timeout.unwrap_or(5),
        ) {
            Ok(crate::aaa::Directory::Accepted) => return Ok(Consulted::Accepted),
            Ok(crate::aaa::Directory::Rejected) => return Ok(Consulted::RejectedBy("LDAP")),
            Err(e) => {
                eprintln!("warning: LDAP directory {} did not answer: {e}", d.server);
                last = Some(e.to_string());
            }
        }
    }
    for t in &aaa.tacacs {
        let timeout = std::time::Duration::from_secs(t.timeout.unwrap_or(3) as u64);
        match crate::aaa::tacacs_authenticate(
            &t.server,
            t.port.unwrap_or(crate::aaa::TACACS_DEFAULT_PORT),
            &t.secret,
            username,
            password,
            timeout,
        ) {
            Ok(crate::aaa::Directory::Accepted) => return Ok(Consulted::Accepted),
            Ok(crate::aaa::Directory::Rejected) => return Ok(Consulted::RejectedBy("TACACS+")),
            Err(e) => {
                eprintln!("warning: TACACS+ server {} did not answer: {e}", t.server);
                last = Some(e.to_string());
            }
        }
    }
    Err(ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        anyhow!(
            "no authentication server answered ({}), and no local password matched",
            last.unwrap_or_else(|| "none configured".into())
        ),
    ))
}

/// A yescrypt cost-5 hash used only for nonexistent/unpassworded accounts. An
/// account that does not exist, or has no password, is checked against this,
/// so a guess at it takes as long as a guess at a real account — and the time
/// an answer took does not say which accounts exist.
const DUMMY_HASH: &str =
    "$y$j9T$0123456789012345678901$1VcHubGHqsZAACV5huXbEB8ftqsiYRf4gVxfgi745Y6";

/// The whole of signing in, in one place so the refusals can be read together.
///
/// **Every refused credential is the same refusal.** An unknown account, a
/// wrong password, an account with no password, a missing or wrong one-time
/// code and a directory's "no" all answer 401 in the same words, and an account
/// with no hash still costs a hash — so neither the answer nor its timing says
/// which part was right. Earlier the refusals differed, and "needs a one-time
/// code" told whoever asked that the password they had just tried was the
/// right one. What actually decided is written to the log, for the operator.
fn sign_in(
    state: &ApiState,
    username: &str,
    password: &str,
    code: &str,
) -> Result<Value, ApiError> {
    // The per-attempt slowdown and its counting happen in `post_login`, before
    // this runs — and crucially off the blocking pool, awaited asynchronously —
    // so a flood of guesses cannot pin blocking threads here.
    let appliance = state
        .appliance()
        .map_err(|e| ApiError::internal(anyhow!("reading the configuration: {e}")))?;
    let login = appliance
        .system
        .logins
        .iter()
        .find(|l| l.username == username);

    let refused = |why: &str| {
        eprintln!("sign-in refused for {username:?}: {why}");
        ApiError::new(
            StatusCode::UNAUTHORIZED,
            anyhow!("that username and password were not accepted"),
        )
    };

    // Local first, then the directory. Deliberately in that order and not
    // configurable: a box whose directory is unreachable must still be
    // enterable by the account written on it, and that is precisely the moment
    // the directory is likely to be unreachable.
    let stored = login.and_then(|l| l.hashed_password.as_deref());
    let local_ok = match crate::passwd::verify(password, stored.unwrap_or(DUMMY_HASH)) {
        Ok(matched) => matched && stored.is_some(),
        // An unverifiable hash is not a wrong password. The operator is told in
        // the log; the caller gets the refusal everybody gets.
        Err(e) => {
            eprintln!("warning: the password hash of {username:?} cannot be checked: {e:#}");
            false
        }
    };
    let mut via_directory = false;
    if !local_ok {
        let aaa = &appliance.system.aaa;
        if !aaa.has_servers() {
            // No directory of ANY kind to fall back to, so the local answer is
            // the answer. Checking only RADIUS here refused every non-local login
            // on an LDAP-only box, because `ask_the_directory` (which tries LDAP
            // after RADIUS) was never reached.
            return Err(refused(match (login, stored) {
                (None, _) => "no such account",
                (Some(_), None) => "the account has no password set",
                (Some(_), Some(_)) => "wrong password",
            }));
        }
        match state
            .directory
            .consult(aaa, &appliance.system.hostname, username, password)?
        {
            Consulted::Accepted => via_directory = true,
            // Which protocol decided goes to the log, where an operator with
            // three kinds of server configured looks for it — not into the
            // answer, which must read the same as a local refusal.
            Consulted::RejectedBy(method) => {
                return Err(refused(&format!("{method} refused")));
            }
        }
    }

    // A second factor is checked after the password and never instead of it.
    // Both arrive in the one request, so a missing code is refused exactly like
    // a wrong password: the console always offers the field, and an account
    // that has no code ignores it.
    if let Some(secret) = login.and_then(|l| l.totp.as_deref()) {
        // Replay records are durable appliance state, not sessions: sweeping
        // expired API sessions or restarting this listener must not reset them.
        let replay_dir = state
            .tokens_dir
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("totp-replay");
        match crate::aaa::totp_consume(&replay_dir, username, secret, code, crate::aaa::unix_now())
        {
            Ok(true) => {}
            Ok(false) => return Err(refused("wrong or already consumed one-time code")),
            Err(e) => return Err(refused(&format!("one-time code: {e:#}"))),
        }
    }

    // What the account may do. A directory account with no local entry falls
    // back to the configured default group; without one it gets nothing, which
    // is what stops a configured server from handing management access to
    // everybody in the directory.
    let Some((permission, grant)) = crate::api_session::grant(&appliance, username, via_directory)
    else {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            anyhow!(
                "{username} may log in to this appliance but has no management                  access — give the account a permission group"
            ),
        ));
    };

    // The username names the caller everywhere the session is used, and a
    // directory-authenticated account (RADIUS/LDAP/TACACS+ default-group)
    // carries one straight from the request. Hold it to the shape a local
    // account must have before a session is opened in its name.
    if !valid_account_name(username) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            anyhow!("the account name is not a valid username"),
        ));
    }

    // A new session, under the grant just checked. The same grant is
    // recomputed on every use, so changing any of what it rests on ends it.
    let token = crate::api_session::open(
        &state.tokens_dir,
        username,
        permission,
        via_directory,
        grant,
        crate::aaa::unix_now(),
    )
    .map_err(|e| ApiError::internal(anyhow!("opening a session: {e:#}")))?;
    Ok(json!({
        "token": token,
        "user": username,
        "permission": match permission {
            crate::config::Permission::ReadOnly => "read-only",
            crate::config::Permission::ReadWrite => "read-write",
        },
    }))
}

/// How long to slow a failed sign-in: 250 ms per attempt this (account,
/// origin) made in its window, capped at 2 s. Awaited asynchronously by
/// [`post_login`], never slept on a thread, so it costs a guesser time without
/// costing the server a worker.
fn attempt_delay(attempts: u32) -> std::time::Duration {
    std::time::Duration::from_millis(250 * attempts.min(8) as u64)
}

/// A 429 that says when to come back.
fn too_many(refusal: &crate::api_throttle::Refusal, message: String) -> ApiError {
    ApiError::new(StatusCode::TOO_MANY_REQUESTS, anyhow!(message))
        .with_retry_after(refusal.retry_after())
}

/// `GET /api/v1/health` — liveness, no auth.
/// `GET /api/v1/openapi.json` — the API as OpenAPI 3.1. See [`crate::openapi`].
async fn get_openapi() -> Response {
    (
        StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        crate::openapi::pretty(),
    )
        .into_response()
}

async fn health() -> Json<Value> {
    Json(json!({ "status": "ok" }))
}

/// Reload rotated machine credentials without restarting management. Never use
/// a cached credential after its persistent source becomes unreadable.
fn machine_token(state: &ApiState) -> Result<String> {
    use std::{io::Read, os::unix::fs::MetadataExt};
    let Some(path) = &state.token_path else {
        anyhow::ensure!(!state.token.is_empty(), "empty machine credential");
        return Ok(state.token.clone());
    };
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    anyhow::ensure!(
        meta.is_file()
            && meta.uid() == unsafe { libc::geteuid() }
            && meta.mode() & 0o077 == 0
            && meta.len() <= 4096,
        "unsafe machine credential file"
    );
    let mut token = String::new();
    file.take(4097).read_to_string(&mut token)?;
    let token = token.trim();
    anyhow::ensure!(
        !token.is_empty() && token.len() <= 4096,
        "invalid machine credential"
    );
    Ok(token.into())
}

fn require_ha_machine(state: &ApiState, caller: &Caller) -> Result<(), ApiError> {
    if state.tls_pin.is_none() || caller.credential == Credential::Session {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            anyhow!(
                "HA enrollment and config-sync require TLS and the config-sync or machine credential"
            ),
        ));
    }
    Ok(())
}

/// `GET /api/v1/ha/proof/<nonce>` — prove, without sending it, that this member
/// holds the enrollment credential, bound to a fresh nonce and this listener's
/// TLS key (so it cannot be relayed to another endpoint).
///
/// It is unauthenticated by design — the peer has nothing else to show yet —
/// so it is an oracle anybody can query, and the key is what an offline guess
/// targets (CTRL-01). Three things now hold that down: the key is the
/// config-sync secret, which must be strong to be admitted; it is no longer
/// the full-access machine token; and each source gets
/// [`crate::api_throttle::HA_PROOFS`] proofs per window. A box with no
/// config-sync secret keys the proof with its random machine token, which
/// nobody can guess. The HMAC itself is unchanged so a member that has not
/// been updated yet can still pair with one that has.
async fn ha_proof(
    State(state): State<Arc<ApiState>>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    UrlPath(nonce): UrlPath<String>,
) -> Result<Json<Value>, ApiError> {
    let pin = state
        .tls_pin
        .clone()
        .ok_or_else(|| ApiError::new(StatusCode::FORBIDDEN, anyhow!("HA proof requires TLS")))?;
    if let Some(ConnectInfo(peer)) = connect_info {
        let source = crate::api_throttle::source(peer.ip());
        crate::api_throttle::tables()
            .ha_proofs
            .count(&source)
            .map_err(|refusal| {
                too_many(
                    &refusal,
                    "too many HA enrollment proofs requested from your address; try again later"
                        .into(),
                )
            })?;
        eprintln!("api: HA enrollment proof requested from {source}");
    }
    let key = enrollment_key(&state).map_err(ApiError::internal)?;
    // A weak secret is what an offline guess is after; an upgraded box that
    // still holds one keeps its pairing but hands out no proof of it until
    // the secret is rotated (pairing with it is refused at admission anyway).
    if peer_secret_is_weak(&state) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            anyhow!(
                "this member's config-sync secret is too weak to prove; rotate it with \
                 `sentinel ha secret generate` before pairing"
            ),
        ));
    }
    let proof = crate::ha::enrollment_proof(&key, &nonce, &pin).map_err(ApiError::bad_request)?;
    Ok(Json(json!({"proof": proof})))
}

/// The credential the enrollment proof is keyed with: the one a pairing peer
/// will present next — the config-sync secret when one is configured, else
/// the machine token.
fn enrollment_key(state: &ApiState) -> Result<String> {
    if let Some(secret) = state.appliance().ok().as_ref().and_then(peer_secret) {
        return Ok(secret.to_string());
    }
    machine_token(state)
}

async fn ha_enrollment(
    State(state): State<Arc<ApiState>>,
    axum::Extension(caller): axum::Extension<Caller>,
) -> Result<Response, ApiError> {
    require_ha_machine(&state, &caller)?;
    let peer = caller.credential == Credential::Peer;
    // The apply lock can be held for minutes by a provisional worker; waiting
    // for it on an async worker parked that worker (CTRL-06).
    tokio::task::spawn_blocking(move || enrollment_document(&state, peer))
        .await
        .map_err(|e| ApiError::internal(anyhow!("enrollment task: {e}")))?
}

/// The member's configuration for the pairing peer, and its revision.
///
/// To the peer credential the document is handed without the sections the
/// receiver never takes from a pairing anyway ([`enrollment_view`]): it used
/// to carry every account's password hash and TOTP secret and the AAA
/// servers' secrets, an offline crack away from an administrator login
/// (CTRL-09). The revision is the view's own, so a pairing client — this
/// release's or an older one — finds the document consistent, and
/// [`receive_pairing`] accepts that revision as the baseline.
fn enrollment_document(state: &ApiState, peer: bool) -> Result<Response, ApiError> {
    let _transaction = system::apply_lock().map_err(ApiError::internal)?;
    let mut appliance = state.appliance().map_err(ApiError::internal)?;
    if peer {
        appliance = enrollment_view(appliance);
    }
    let revision = crate::ha::revision(&appliance).map_err(ApiError::internal)?;
    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({"appliance": appliance, "revision": revision})),
    )
        .into_response())
}

/// `a` without its account list, AAA servers and update channels — the
/// secret-bearing parts of the management trust a pairing never changes
/// ([`crate::configsync::keep_member_trust`]). SSH, groups and the console
/// carry no secret and stay: the pairing peer captures the SSH binding as
/// this member's identity.
fn enrollment_view(mut a: Appliance) -> Appliance {
    a.system.logins = Vec::new();
    a.system.aaa = Default::default();
    a.update = None;
    a
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PairRequest {
    pub expected_revision: String,
    pub appliance: Appliance,
}

async fn ha_pair(
    State(state): State<Arc<ApiState>>,
    axum::Extension(caller): axum::Extension<Caller>,
    Json(request): Json<PairRequest>,
) -> Result<Json<Value>, ApiError> {
    require_ha_machine(&state, &caller)?;
    let peer = caller.credential == Credential::Peer;
    // A flock and a full live apply (systemctl, link waits): never on an async
    // worker (CTRL-06), like every other mutating handler.
    tokio::task::spawn_blocking(move || receive_pairing(&state, request, peer))
        .await
        .map_err(|e| ApiError::internal(anyhow!("pairing task: {e}")))?
}

fn receive_pairing(
    state: &ApiState,
    mut request: PairRequest,
    peer: bool,
) -> Result<Json<Value>, ApiError> {
    let _transaction = system::apply_lock().map_err(ApiError::internal)?;
    let local = state.appliance().map_err(ApiError::internal)?;
    // A pairing is not a way to replace who manages this member (CTRL-09):
    // its accounts, AAA, update trust, SSH server and console stay its own.
    // Applied before the revision comparison, so a retried pairing whose
    // acknowledgement was lost is still recognised as already applied.
    crate::configsync::keep_member_trust(&mut request.appliance, &local);
    crate::configsync::keep_member_session_sources(&mut request.appliance, &local);
    request
        .appliance
        .validate()
        .map_err(ApiError::bad_request)?;
    crate::admission::check(Some(&local), &request.appliance).map_err(ApiError::bad_request)?;
    if request.appliance.fleet != local.fleet {
        return Err(ApiError::bad_request(anyhow!(
            "HA enrollment cannot replace the member's fleet identity"
        )));
    }
    if request.appliance.fabric != local.fabric {
        return Err(ApiError::bad_request(anyhow!(
            "HA enrollment cannot replace the member's fabric host identity"
        )));
    }
    let desired = crate::ha::revision(&request.appliance).map_err(ApiError::internal)?;
    let current = crate::ha::revision(&local).map_err(ApiError::internal)?;
    if desired == current {
        return Ok(Json(json!({"saved": true, "revision": desired})));
    }
    // The peer read the enrollment view, not the full document.
    let viewed =
        crate::ha::revision(&enrollment_view(local.clone())).map_err(ApiError::internal)?;
    if current != request.expected_revision && viewed != request.expected_revision {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            anyhow!("configuration changed during enrollment; reload and retry"),
        ));
    }
    // Enrollment is how an unpaired member gets its pair; it is not a way for
    // the peer credential to rewrite a member that is already paired — its
    // addresses, listeners, secret and peer identity (CTRL-09). Repeating a
    // completed pairing is answered above as already applied; anything else
    // on a paired member needs the member's own machine credential, or
    // unpairing it first.
    if peer && local.system.ha.as_ref().is_some_and(|h| h.enabled) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            anyhow!(
                "this member is already paired; the config-sync credential cannot re-pair it \
                 with a different configuration"
            ),
        ));
    }
    let next = request
        .appliance
        .system
        .ha
        .as_ref()
        .filter(|h| h.enabled && h.peer_identity.is_some())
        .ok_or_else(|| {
            ApiError::bad_request(anyhow!("complete paired HA configuration required"))
        })?;
    if let Some(existing) = local.system.ha.as_ref().filter(|h| h.enabled)
        && (existing.cluster != next.cluster || existing.node() != next.node())
    {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            anyhow!("member already belongs to another active HA identity"),
        ));
    }
    // Received enrollment must not enqueue a reverse configuration push.
    replace_config(state, request.appliance)
}

/// `GET /api/v1/config` — the running appliance config as JSON (the same
/// [`Appliance`] the CLI edits), with every secret redacted. A read-only token
/// can reach this endpoint, so the config-sync secret (the peer credential every
/// member of the pair accepts), WireGuard private keys, IPsec PSKs, RADIUS
/// and TACACS+ secrets, the SNMP community and login password hashes / TOTP
/// secrets are all replaced by [`REDACTED`] before the config leaves the box.
async fn get_config(State(state): State<Arc<ApiState>>) -> Result<Json<Value>, ApiError> {
    let appliance = state.appliance().map_err(ApiError::internal)?;
    let mut value = serde_json::to_value(&appliance)
        .map_err(|e| ApiError::internal(anyhow!("serialising the configuration: {e}")))?;
    redact_secrets(&mut value);
    Ok(Json(value))
}

/// `PUT /api/v1/config` — replace the running config from a JSON body. This is
/// the "one config model" proof: the body is parsed+validated exactly like the
/// CLI (`Appliance::from_json`), applied to the running system through the exact
/// live-apply path a `commit` takes ([`repl::apply_live`]) — unless apply is
/// disabled (off-box) — and persisted through the same save path as the CLI
/// `save` ([`session::persist_appliance`]). A bad config is rejected (400) with
/// the validation error before anything is applied or saved.
///
/// The body is usually what `GET /config` returned, edited — so every secret in
/// it reads as [`REDACTED`]. The marker means "keep the secret that is there"
/// ([`restore_withheld_json`]); stored verbatim it would have replaced every
/// live secret with a word everybody knows (audit 2026-11-27, P0-5a).
async fn put_config(
    State(state): State<Arc<ApiState>>,
    axum::Extension(caller): axum::Extension<Caller>,
    body: String,
) -> Result<Json<Value>, ApiError> {
    tokio::task::spawn_blocking(move || {
        // Downloads and lookups first, outside the lock (audit §5.5).
        if state.apply.enabled
            && let Ok(document) = serde_json::from_str::<Value>(&body)
        {
            repl::refresh_groups_in(&document);
        }
        // The secrets restored are the ones the transaction then replaces:
        // read under the same lock `management_replace` takes (reentrant).
        let _transaction = system::apply_lock().map_err(ApiError::internal)?;
        let body = restore_withheld_json(&state, &body)?;
        let appliance = Appliance::from_json(&body).map_err(ApiError::bad_request)?;
        management_replace(&state, &caller, appliance)
    })
    .await
    .map_err(|error| ApiError::internal(anyhow!("configuration task: {error}")))?
}

/// [`restore_withheld_secrets`] for a JSON document. A body without the marker
/// is passed through untouched, byte for byte.
fn restore_withheld_json(state: &ApiState, body: &str) -> Result<String, ApiError> {
    if !body.contains(REDACTED) {
        return Ok(body.to_string());
    }
    let mut candidate: Value =
        serde_json::from_str(body).map_err(|e| ApiError::bad_request(e.into()))?;
    let current = state.appliance().map_err(ApiError::internal)?;
    let current = serde_json::to_value(&current).map_err(|e| ApiError::internal(e.into()))?;
    refuse_unmatched_markers(redact::restore_redacted(&mut candidate, &current))?;
    serde_json::to_string(&candidate).map_err(|e| ApiError::internal(e.into()))
}

/// A marker the restore could not match stands for no secret on this
/// appliance; it is refused rather than stored as the value.
fn refuse_unmatched_markers(unmatched: Vec<String>) -> Result<(), ApiError> {
    if unmatched.is_empty() {
        return Ok(());
    }
    Err(ApiError::bad_request(anyhow!(
        "{} reads as the redaction marker {REDACTED:?}, but this appliance holds no secret \
         there to keep (a new or renamed entry, or one that never had it); set the value itself",
        unmatched.join(", ")
    )))
}

/// Advisories are public operator guidance, not another configuration export.
/// Scrub even short secret values duplicated into a label, including the debug
/// spelling used by warnings, and keep each warning on one display line.
fn configuration_advisories(appliance: &Appliance) -> Vec<String> {
    let mut secrets = redact::every_secret_value(appliance);
    for secret in secrets.clone() {
        let quoted = format!("{secret:?}");
        secrets.push(quoted[1..quoted.len() - 1].to_string());
    }
    secrets.sort_by_key(|secret| std::cmp::Reverse(secret.len()));
    secrets.dedup();
    appliance
        .warnings()
        .into_iter()
        .map(|warning| {
            let scrubbed = redact::scrub_text(&warning, &secrets);
            let mut line = String::new();
            for character in scrubbed.chars() {
                if character.is_control() {
                    line.extend(character.escape_debug());
                } else {
                    line.push(character);
                }
            }
            line
        })
        .collect()
}

/// Additive response fields leave admission/confirmation identities intact.
/// `/configure` already has an output consumed by the UI warning renderer;
/// document and whole-config callers use the structured array directly.
fn with_configuration_advisories(mut response: Value, warnings: &[String]) -> Value {
    if let Some(output) = response.get_mut("output")
        && let Some(text) = output.as_str()
    {
        let mut text = text.to_string();
        for warning in warnings {
            text.push_str("\nwarning: ");
            text.push_str(warning);
        }
        *output = Value::String(text);
    }
    response["warnings"] = json!(warnings);
    response
}

/// All administrator writes use the same transaction; HA enrollment and
/// config-sync retain their authenticated machine protocol and refuse a pending
/// local transaction. Off-box CLI emulation has no live network to lock out.
fn management_replace(
    state: &ApiState,
    caller: &Caller,
    appliance: Appliance,
) -> Result<Json<Value>, ApiError> {
    let _transaction = system::apply_lock().map_err(ApiError::internal)?;
    let _file = system::lock_config_at(&state.config_path.with_extension("transaction.lock"))
        .map_err(ApiError::internal)?;
    // An account exists only in a saved configuration, so for one there is
    // always a document to compare with; the machine caller may be writing
    // the first.
    if caller.user.is_some() {
        let current = state.appliance().map_err(ApiError::internal)?;
        refuse_machine_trust_change(caller, &current, &appliance)?;
    }
    crate::admission::check_saved(&state.config_path, state.apply.enabled, &appliance)
        .map_err(ApiError::bad_request)?;
    crate::safe_apply::ensure_writable(&state.config_path)
        .map_err(|error| ApiError::new(StatusCode::CONFLICT, error))?;
    ensure_no_cli_confirmation(state)?;
    if state.apply.enabled {
        let warnings = configuration_advisories(&appliance);
        let seconds = state
            .appliance()
            .map_err(ApiError::internal)?
            .services
            .web
            .confirm_timeout
            .unwrap_or(60);
        crate::safe_apply::begin(&state.config_path, &appliance, &state.apply, seconds)
            .map(|response| Json(with_configuration_advisories(response, &warnings)))
            .map_err(ApiError::internal)
    } else {
        replace_config(state, appliance)
    }
}

async fn get_telemetry_snapshot(State(state): State<Arc<ApiState>>) -> Result<Response, ApiError> {
    let frame = state
        .telemetry
        .snapshot()
        .await
        .map_err(|error| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, error))?;
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(frame)).into_response())
}

async fn get_telemetry(
    State(state): State<Arc<ApiState>>,
    headers: axum::http::HeaderMap,
) -> Response {
    use tokio_stream::StreamExt;
    let credential = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .unwrap_or_default()
        .to_string();
    // Re-checked every few seconds, not per frame, and off the async runtime:
    // resolving a caller reads and parses files.
    let receiver = state.telemetry.subscribe();
    let stream = crate::telemetry::client_stream(receiver, move || {
        let (state, credential) = (state.clone(), credential.clone());
        async move {
            tokio::task::spawn_blocking(move || resolve_caller(&state, &credential).is_some())
                .await
                .unwrap_or(false)
        }
    })
    .map(|frame| {
        frame.map(|value| {
            axum::response::sse::Event::default()
                .event("telemetry")
                .json_data(value)
                .expect("JSON telemetry value")
        })
    });
    let mut response = axum::response::Sse::new(stream)
        .keep_alive(axum::response::sse::KeepAlive::default())
        .into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response
        .headers_mut()
        .insert("x-accel-buffering", header::HeaderValue::from_static("no"));
    response
}

async fn get_transaction(State(state): State<Arc<ApiState>>) -> Result<Json<Value>, ApiError> {
    crate::safe_apply::status(&state.config_path)
        .map(Json)
        .map_err(ApiError::internal)
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Confirmation {
    id: String,
}
async fn post_confirm(
    State(state): State<Arc<ApiState>>,
    Json(request): Json<Confirmation>,
) -> Result<Json<Value>, ApiError> {
    tokio::task::spawn_blocking(move || {
        let result = crate::safe_apply::confirm(&state.config_path, &request.id, &state.apply)
            .map_err(|e| ApiError::new(StatusCode::CONFLICT, e))?;
        sync_user_tokens(&state).map_err(ApiError::internal)?;
        Ok(Json(result))
    })
    .await
    .map_err(|error| ApiError::internal(anyhow!("confirmation task: {error}")))?
}
async fn post_revert(
    State(state): State<Arc<ApiState>>,
    Json(request): Json<Confirmation>,
) -> Result<Json<Value>, ApiError> {
    tokio::task::spawn_blocking(move || {
        let reverted = crate::safe_apply::revert(&state.config_path, &request.id, &state.apply)
            .map_err(|e| ApiError::new(StatusCode::CONFLICT, e))?;
        if reverted {
            sync_user_tokens(&state).map_err(ApiError::internal)?;
        }
        Ok(Json(json!({"reverted":reverted,"reverting":!reverted})))
    })
    .await
    .map_err(|error| ApiError::internal(anyhow!("recovery request: {error}")))?
}

/// The administrator's way out of a recovery that gave up. Write-gated like
/// every other POST; refused (409) while recovery is still retrying.
async fn post_accept_current(
    State(state): State<Arc<ApiState>>,
    Json(request): Json<Confirmation>,
) -> Result<Json<Value>, ApiError> {
    tokio::task::spawn_blocking(move || {
        crate::safe_apply::accept_current(&state.config_path, Some(&request.id))
            .map(Json)
            .map_err(|e| ApiError::new(StatusCode::CONFLICT, e))
    })
    .await
    .map_err(|error| ApiError::internal(anyhow!("recovery request: {error}")))?
}

async fn get_config_document(
    State(state): State<Arc<ApiState>>,
    axum::Extension(caller): axum::Extension<Caller>,
) -> Result<Response, ApiError> {
    if !caller.permission.may_write() {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            anyhow!("full configuration documents require write access"),
        ));
    }
    // The full document, but no secret in it (P0-5b): an account edits the
    // configuration, it is not handed every administrator's TOTP seed and
    // every VPN key, and it does not become the peer that pushes it. Each
    // secret comes back as the redaction marker, which `apply_document` reads
    // as "unchanged". The revision is the real document's, so the
    // compare-and-swap still guards exactly what is on disk.
    let disclosure = Disclosure::for_caller(caller.user.as_deref(), caller.permission);
    tokio::task::spawn_blocking(move || read_config_document(&state, disclosure))
        .await
        .map_err(|error| ApiError::internal(anyhow!("reading configuration document: {error}")))?
}
fn read_config_document(state: &ApiState, disclosure: Disclosure) -> Result<Response, ApiError> {
    let _lock = system::apply_lock().map_err(ApiError::internal)?;
    let appliance = state.appliance().map_err(ApiError::internal)?;
    let shown = redact::appliance(&appliance, disclosure).map_err(ApiError::internal)?;
    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({
            "toml":shown.to_toml().map_err(ApiError::internal)?,
            "revision":crate::ha::revision(&appliance).map_err(ApiError::internal)?
        })),
    )
        .into_response())
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DocumentRequest {
    toml: String,
    expected_revision: String,
    #[serde(default)]
    validate_only: bool,
}
async fn post_config_document(
    State(state): State<Arc<ApiState>>,
    axum::Extension(caller): axum::Extension<Caller>,
    Json(request): Json<DocumentRequest>,
) -> Result<Json<Value>, ApiError> {
    tokio::task::spawn_blocking(move || apply_document(&state, request, &caller))
        .await
        .map_err(|error| ApiError::internal(anyhow!("document task: {error}")))?
}
fn apply_document(
    state: &ApiState,
    request: DocumentRequest,
    caller: &Caller,
) -> Result<Json<Value>, ApiError> {
    let disclosure = Disclosure::for_caller(caller.user.as_deref(), caller.permission);
    // Downloads and lookups first, outside the lock (audit §5.5); a review
    // compiles nothing, so it fetches nothing.
    if state.apply.enabled
        && !request.validate_only
        && let Ok(document) = toml::from_str::<toml::Value>(&request.toml)
        && let Ok(document) = serde_json::to_value(document)
    {
        repl::refresh_groups_in(&document);
    }
    let _lock = system::apply_lock().map_err(ApiError::internal)?;
    let _file = system::lock_config_at(&state.config_path.with_extension("transaction.lock"))
        .map_err(ApiError::internal)?;
    let previous = state.appliance().map_err(ApiError::internal)?;
    let text = restore_withheld_secrets(&request.toml, &previous)?;
    let candidate = Appliance::from_toml(&text).map_err(ApiError::bad_request)?;
    if crate::ha::revision(&previous).map_err(ApiError::internal)? != request.expected_revision {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            anyhow!("configuration changed; reload and review the new baseline"),
        ));
    }
    // Refused at review already, not only at apply: a diff the console shows
    // as reviewable should be one it can then apply.
    refuse_machine_trust_change(caller, &previous, &candidate)?;
    crate::admission::check(Some(&previous), &candidate).map_err(ApiError::bad_request)?;
    let warnings = configuration_advisories(&candidate);
    if request.validate_only {
        // The review diff is read back like the document itself: a context
        // line beside an edited `[system.config-sync]` would otherwise print
        // the credential the document withheld.
        let shown = |a: &Appliance| {
            redact::appliance(a, disclosure)
                .and_then(|a| a.to_toml())
                .map_err(ApiError::internal)
        };
        return Ok(Json(with_configuration_advisories(
            json!({"valid":true,"diff":crate::diff::unified(&shown(&previous)?, &shown(&candidate)?)}),
            &warnings,
        )));
    }
    crate::safe_apply::ensure_writable(&state.config_path)
        .map_err(|error| ApiError::new(StatusCode::CONFLICT, error))?;
    ensure_no_cli_confirmation(state)?;
    let seconds = previous.services.web.confirm_timeout.unwrap_or(60);
    crate::safe_apply::begin(&state.config_path, &candidate, &state.apply, seconds)
        .map(|response| Json(with_configuration_advisories(response, &warnings)))
        .map_err(ApiError::internal)
}

/// Put back every secret a reader's copy of the document carried only as
/// [`REDACTED`] (see [`get_config_document`]), before the document is parsed:
/// the marker is no secret, and stored it would become one everybody knows. A
/// marker with no secret behind it is refused. A document without the marker
/// is passed through untouched, byte for byte.
fn restore_withheld_secrets(text: &str, current: &Appliance) -> Result<String, ApiError> {
    if !text.contains(REDACTED) {
        return Ok(text.to_string());
    }
    let parsed: toml::Value = toml::from_str(text).map_err(|e| ApiError::bad_request(e.into()))?;
    let mut candidate = serde_json::to_value(parsed).map_err(|e| ApiError::internal(e.into()))?;
    let current = serde_json::to_value(current).map_err(|e| ApiError::internal(e.into()))?;
    refuse_unmatched_markers(redact::restore_redacted(&mut candidate, &current))?;
    let restored: toml::Value =
        serde_json::from_value(candidate).map_err(|e| ApiError::internal(e.into()))?;
    toml::to_string(&restored).map_err(|e| ApiError::internal(e.into()))
}

/// What decides who holds the machine credential and where it is sent, by the
/// name the CLI gives it and its path in a serialised [`Appliance`].
///
/// The credential itself first — the config-sync secret is the peer credential
/// every member accepts for config-sync and pairing, so whoever chooses it can
/// push shared policy to the pair and no account change can withdraw it (it is
/// no longer also the full-access machine token, CTRL-01); the witness secret is the same pairing
/// credential and the witness key is derived from it. Then the places it is
/// sent: the config-sync push and the stack view present it to every
/// `config-sync peer`, verified against `peer-fingerprint` — set, it pins the
/// peer and skips the proof a trust-on-first-use contact has to give, so a
/// fingerprint of the account's own key is the credential delivered to its
/// host. A paired member's peer derives its own peer and pin from this
/// member's `ha management-fingerprint` and the `peer-identity` endpoint and
/// fingerprint, so those decide the same thing one push later.
///
/// Not in the list: the management listen address and port the pair's
/// endpoint is also derived from. Moving the console is ordinary
/// administration, and with the pin out of reach the credential still only
/// reaches the key this member was paired with.
const MACHINE_TRUST: &[(&str, &[&str])] = &[
    (
        "system config-sync secret",
        &["system", "config-sync", "secret"],
    ),
    (
        "system config-sync peer",
        &["system", "config-sync", "peer"],
    ),
    (
        "system config-sync peer-fingerprint",
        &["system", "config-sync", "peer-fingerprint"],
    ),
    (
        "system ha-witness secret",
        &["system", "ha-witness", "secret"],
    ),
    ("system ha-witness key", &["system", "ha-witness", "key"]),
    (
        "system ha management-fingerprint",
        &["system", "ha", "management-fingerprint"],
    ),
    (
        "system ha peer-identity management-endpoint",
        &["system", "ha", "peer-identity", "management-endpoint"],
    ),
    (
        "system ha peer-identity management-fingerprint",
        &["system", "ha", "peer-identity", "management-fingerprint"],
    ),
];

/// The [`MACHINE_TRUST`] fields whose value differs between `current` and
/// `next`. Values, not presence of a write: a document sent back unchanged —
/// the withheld credential restored from its marker included — changes none.
fn machine_trust_changes(current: &Appliance, next: &Appliance) -> Result<Vec<&'static str>> {
    let (current, next) = (serde_json::to_value(current)?, serde_json::to_value(next)?);
    let at = |value: &Value, path: &[&str]| path.iter().try_fold(value, |v, k| v.get(*k)).cloned();
    Ok(MACHINE_TRUST
        .iter()
        .filter(|(_, path)| at(&current, path) != at(&next, path))
        .map(|(name, _)| *name)
        .collect())
}

/// Refuse an account's write that changes anything in [`MACHINE_TRUST`].
///
/// Withholding the machine credential from an account on read only means
/// something if the account cannot write one of its own choosing, or keep the
/// hidden one and point the hosts it is sent to elsewhere. Every account write
/// path — the document, the whole-config `PUT` and the CLI lines of
/// `/configure` — calls this with the configuration it is about to replace.
/// The machine caller (the peer that pairs and pushes) and the CLI on the box
/// itself, which does not come through here, may still change all of it.
fn refuse_machine_trust_change(
    caller: &Caller,
    current: &Appliance,
    next: &Appliance,
) -> Result<(), ApiError> {
    if caller.user.is_none() {
        return Ok(());
    }
    let changed = machine_trust_changes(current, next).map_err(ApiError::internal)?;
    if changed.is_empty() {
        return Ok(());
    }
    Err(ApiError::new(
        StatusCode::FORBIDDEN,
        anyhow!(
            "{} decides who holds this firewall's machine credential or where it is sent, \
             and an account cannot change it; change it on the appliance itself with \
             `sentinel configure` (or `sentinel ha pair` for a pairing)",
            changed.join(", ")
        ),
    ))
}

/// Receive the shared half of another firewall's configuration.
///
/// The transport is deliberately distinct from the administrator's full
/// `PUT /config`: a peer must never rename this box, take its management
/// addresses, turn its config-sync peers into itself, or overwrite the
/// endpoint used for conntrack state. The remaining document is still applied
/// atomically through the ordinary configuration path, so firewall policy,
/// services and routing policy converge exactly as a local commit would.
///
/// Only the machine credential may push. An account token — even a read-write
/// one — reaching this endpoint would replace the running configuration
/// outright, without the commit-confirm window every account change goes
/// through.
///
/// The push names the shared revisions it was built on (`?base=…`, see
/// [`crate::configsync::shared_revision`]). It applies only where this member
/// still holds one of them, or already holds exactly what arrives — a re-sent
/// push whose acknowledgement was lost. Anything else is a `409 Conflict`:
/// this member changed too, and applying the push would silently overwrite
/// that change while the sender, in turn, overwrote its own with ours. A push
/// that names no base comes from a member too old to say what it was built
/// on; it is treated as a conflict unless it changes nothing, because HA
/// members are upgraded together and refusing is the side that loses nothing.
///
/// One exception: the first push a member ever receives. Two boxes set up for
/// config-sync are configured independently and share no base yet — the
/// receiver was armed with nothing but the credential — so the first push
/// is the synchronization itself, as it always was. It applies only while this
/// member also has no undelivered change of its own in its outbox: two members
/// committing at once before they ever synchronized refuse each other like any
/// later pair would. A durable authorization beside the configuration consumes
/// this exemption BEFORE apply. A failed first apply may retry only that exact
/// shared policy on the unchanged full baseline, without a local pending edit.
async fn put_config_sync(
    State(state): State<Arc<ApiState>>,
    axum::Extension(caller): axum::Extension<Caller>,
    axum::extract::Query(query): axum::extract::Query<HashMap<String, String>>,
    body: String,
) -> Result<Json<Value>, ApiError> {
    require_ha_machine(&state, &caller)?;
    let incoming = Appliance::from_json(&body).map_err(ApiError::bad_request)?;
    tokio::task::spawn_blocking(move || {
        // Downloads and lookups first, outside the lock (audit §5.5).
        if state.apply.enabled {
            repl::refresh_groups(&incoming);
        }
        receive_synced_config(&state, incoming, &query)
    })
    .await
    .map_err(|error| ApiError::internal(anyhow!("config-sync task: {error}")))?
}

fn receive_synced_config(
    state: &ApiState,
    incoming: Appliance,
    query: &HashMap<String, String>,
) -> Result<Json<Value>, ApiError> {
    let _transaction = system::apply_lock().map_err(ApiError::internal)?;
    let _file = system::lock_config_at(&state.config_path.with_extension("transaction.lock"))
        .map_err(ApiError::internal)?;
    crate::safe_apply::ensure_writable(&state.config_path)
        .map_err(|error| ApiError::new(StatusCode::CONFLICT, error))?;
    ensure_no_cli_confirmation(state)?;
    let local = state.appliance().map_err(ApiError::internal)?;
    let merged = merge_synced_config(incoming, &local).map_err(ApiError::bad_request)?;
    // Admission precedes prepare: a refused policy must not consume the
    // receiver's one-shot initial synchronization authorization.
    crate::admission::check(Some(&local), &merged).map_err(ApiError::bad_request)?;
    let received = crate::configsync::shared_revision(&merged).map_err(ApiError::internal)?;
    crate::configsync::receive::prepare(
        &synchronized_marker(state),
        &local,
        &merged,
        query
            .get(crate::configsync::BASE_PARAMETER)
            .map(String::as_str),
        crate::configsync::has_pending().map_err(ApiError::internal)?,
    )
    .map_err(|error| {
        if error.is::<crate::configsync::receive::Conflict>() {
            ApiError::new(StatusCode::CONFLICT, error)
        } else {
            ApiError::internal(error)
        }
    })?;
    let applied = replace_config(state, merged)?;
    crate::configsync::receive::complete(&synchronized_marker(state), &received)
        .map_err(ApiError::internal)?;
    Ok(applied)
}

/// Durable config-sync participation/authorization, beside its configuration.
/// Legacy plain revision receipts remain valid participation fences.
fn synchronized_marker(state: &ApiState) -> PathBuf {
    state.config_path.with_extension("configsync-received")
}

/// Keep facts that identify one member of an HA pair on that member.
fn merge_synced_config(mut incoming: Appliance, local: &Appliance) -> Result<Appliance> {
    incoming.fleet = local.fleet.clone();
    incoming.fabric = local.fabric.clone();
    if let Some(source) = &incoming.system.ha {
        anyhow::ensure!(
            source.peer_identity.is_some(),
            "paired config-sync requires explicit member identities"
        );
        let target = local
            .system
            .ha
            .as_ref()
            .context("receiver has not been paired")?;
        anyhow::ensure!(
            target.peer_identity.is_some()
                && target.cluster == source.cluster
                && target.node() != source.node(),
            "config-sync HA cluster/member mismatch"
        );
        let mut adjusted = crate::ha::materialize_peer(incoming)?;
        // The sender can capture only its declared interfaces. The receiver
        // may already hold peer-specific addresses/MACs for a future link; an
        // unrelated reverse policy push must not silently discard that intent.
        // Fresh captured facts always win for existing links. Only absent
        // entries are retained from this receiver's own trusted peer profile;
        // deleting one locally remains an explicit, durable operator action.
        let reverse = adjusted
            .system
            .ha
            .as_mut()
            .and_then(|ha| ha.peer_identity.as_mut())
            .context("materialized HA peer identity missing")?;
        for (name, facts) in &target
            .peer_identity
            .as_ref()
            .expect("checked above")
            .interfaces
        {
            reverse
                .interfaces
                .entry(name.clone())
                .or_insert_with(|| facts.clone());
        }
        // Who manages this member, and how, is this member's (CTRL-09), and
        // so are the addresses it sources its own sessions from (CTRL-10).
        crate::configsync::keep_member_trust(&mut adjusted, local);
        crate::configsync::keep_member_session_sources(&mut adjusted, local);
        adjusted.validate()?;
        return Ok(adjusted);
    }
    anyhow::ensure!(
        local.system.ha.as_ref().is_none_or(|h| !h.enabled),
        "cannot remove paired HA through legacy config-sync"
    );
    // Who manages this member, and how — accounts, AAA, update channels and
    // keys, the SSH server (its listen address included, CTRL-10) and the
    // console — is this member's, never the sender's (CTRL-09).
    crate::configsync::keep_member_trust(&mut incoming, local);
    crate::configsync::keep_member_session_sources(&mut incoming, local);
    incoming.system.hostname = local.system.hostname.clone();
    incoming.system.config_sync = local.system.config_sync.clone();
    incoming.system.conntrack_sync = local.system.conntrack_sync.clone();
    // The one HTTPS listener also carries config-sync when the web console is
    // disabled. Keep its receiver-local endpoint; importing the sender's address
    // can strand this member or expose a deliberately loopback-only service.
    // TLS, authentication and other web settings remain synchronized policy.
    incoming.services.web.listen_address = local.services.web.listen_address.clone();
    incoming.services.web.port = local.services.web.port;
    // Shared link intent (MTU, VLAN tags/parents, bridges, services, zones) must
    // converge too. Preserve only the member's addressing/tunnel endpoint facts.
    for interface in &mut incoming.interfaces {
        if let Some(member) = local.interfaces.iter().find(|i| i.name == interface.name) {
            interface.address = member.address.clone();
            interface.address6 = member.address6.clone();
            interface.local = member.local.clone();
        } else {
            anyhow::ensure!(
                interface.address.as_deref().is_none_or(|a| a == "dhcp")
                    && interface
                        .address6
                        .as_deref()
                        .is_none_or(|a| matches!(a, "auto" | "dhcp"))
                    && interface.local.is_none(),
                "interface {} needs its receiver-specific addresses declared on this member before synchronization",
                interface.name
            );
        }
    }
    incoming.protocols.router_id = local.protocols.router_id.clone();
    // Election preference belongs to the member, not the shared policy. Copying
    // the primary's priority onto its backup destroys the intended HA ordering.
    for router in &mut incoming.protocols.vrrp {
        if let Some(member) = local.protocols.vrrp.iter().find(|v| v.name == router.name) {
            router.priority = member.priority;
        }
    }
    incoming.validate()?;
    Ok(incoming)
}

/// Caller holds apply.lock; ordinary writes never accept a CLI trial implicitly.
fn ensure_no_cli_confirmation(state: &ApiState) -> Result<(), ApiError> {
    crate::confirm::ensure_idle_for_write(state.apply.enabled)
        .map_err(|error| ApiError::new(StatusCode::CONFLICT, error))
}

/// Validate, apply and persist a complete, receiver-safe appliance document.
fn replace_config(state: &ApiState, appliance: Appliance) -> Result<Json<Value>, ApiError> {
    let _transaction = system::apply_lock().map_err(ApiError::internal)?;
    let _file = system::lock_config_at(&state.config_path.with_extension("transaction.lock"))
        .map_err(ApiError::internal)?;
    crate::admission::check_saved(&state.config_path, state.apply.enabled, &appliance)
        .map_err(ApiError::bad_request)?;
    crate::safe_apply::ensure_writable(&state.config_path)
        .map_err(|e| ApiError::new(StatusCode::CONFLICT, e))?;
    ensure_no_cli_confirmation(state)?;
    let warnings = configuration_advisories(&appliance);
    // Same live-apply as a CLI `commit` (skipped off-box, mirroring `commit`'s
    // own `act.enabled` gate).
    if state.apply.enabled {
        // The reconcile target for a failed broad apply: the saved config on
        // disk, which still holds the previous config here (this handler applies
        // live first, persists below). `net::apply` is level-triggered, so
        // re-applying it rolls a partial failure back to last-good.
        let last_good = state.appliance().ok();
        repl::apply_live(&appliance, &state.apply, last_good.as_ref())
            .map_err(ApiError::internal)?;
    }
    // Same persist path as a CLI `save` (atomic write + revision archive). If this
    // fails AFTER a successful live apply, the running system already holds the new
    // config while the boot config still holds the old one — a reboot would then
    // silently revert the change (and any SSH-port move with it). Say that plainly
    // rather than returning a bare 500.
    if let Err(e) = session::persist_appliance(&appliance, &state.config_path, true) {
        return Err(ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            if state.apply.enabled {
                anyhow!(
                    "the new config is APPLIED to the running system but could NOT be saved \
                     ({e:#}) — a reboot will revert to the previous config. Fix the cause and \
                     PUT again to persist it."
                )
            } else {
                anyhow!("saving the configuration failed: {e:#}")
            },
        ));
    }

    // Record what is now running, the same running-snapshot a CLI `commit` writes,
    // so a concurrent CLI session can tell the box has moved on under it. Only when
    // it was actually applied live, and best-effort like the CLI path.
    if state.apply.enabled
        && let Ok(toml) = appliance.to_toml()
    {
        let _ =
            crate::system::install_config_file(Path::new(crate::session::Session::RUNNING), &toml);
    }

    // An account whose password, second factor or group just changed must lose
    // its open sessions at the moment the change is saved, not at their next
    // use.
    if let Err(e) = sync_user_tokens(state) {
        eprintln!("warning: could not reconcile API sessions: {e:#}");
    }
    let unused_routes = if state.apply.enabled {
        crate::pending_routes::report(&appliance)
    } else {
        Vec::new()
    };
    Ok(Json(with_configuration_advisories(
        json!({
            "applied": state.apply.enabled,
            // Apart from the advisories: the member that sent this configuration has
            // those of its own, but cannot know which routes work here.
            (crate::configsync::UNUSED_ROUTES): unused_routes,
            "saved": true,
            // Retained for older clients; admission never implicitly confirms a
            // separate CLI trial.
            "confirm_auto_revert_cancelled": false,
            "hostname": appliance.system.hostname,
            "interfaces": appliance.interfaces.len(),
            "rules": appliance.rules.len(),
        }),
        &warnings,
    )))
}

/// Authenticated diagnostics, also available to read-only accounts. Collection
/// never changes system state and its bounded subprocesses run off the runtime.
async fn get_system_health(State(state): State<Arc<ApiState>>) -> Result<Json<Value>, ApiError> {
    tokio::task::spawn_blocking(move || Json(crate::health::collect(&state.config_path)))
        .await
        .map_err(|_| ApiError::internal(anyhow!("system diagnostics unavailable")))
}

/// `GET /api/v1/status` — hostname, service states and interfaces, the same
/// facts `sentinel show status` reports (systemd unit state + iproute2 brief).
async fn get_status(
    State(_state): State<Arc<ApiState>>,
    caller: Option<axum::Extension<Caller>>,
) -> Json<Value> {
    let you = caller.map(|axum::Extension(c)| {
        json!({
            "user": c.user,
            "permission": if c.permission.may_write() { "read-write" } else { "read-only" },
        })
    });
    // Three child processes, off the runtime — this is the endpoint the console
    // polls every five seconds, so it is the one most able to hold a worker.
    let facts = tokio::task::spawn_blocking(|| {
        json!({
            "hostname": system::current_hostname(),
            "services": {
                "firewall": service_state("velstra.service"),
                "routing": service_state("wren.service"),
            },
            "interfaces": brief_interfaces(),
        })
    })
    .await
    .unwrap_or_else(|_| json!({}));
    // Saved rules this version refuses and the boot ran as the previous version
    // enforced them (audit 2026-11-27, P0-2), for a signed-in console to say as
    // plainly as `show system` does. Rule names are configuration: not for an
    // anonymous caller.
    let boot_warnings: Vec<String> = if you.is_some() {
        crate::boot_fallback::read_legacy()
            .into_iter()
            .map(|n| n.message)
            .collect()
    } else {
        Vec::new()
    };
    let mut out = json!({ "you": you });
    if !boot_warnings.is_empty()
        && let Some(o) = out.as_object_mut()
    {
        o.insert("boot_warnings".into(), json!(boot_warnings));
    }
    if let (Some(o), Some(f)) = (out.as_object_mut(), facts.as_object()) {
        for (k, v) in f {
            o.insert(k.clone(), v.clone());
        }
    }
    Json(out)
}

/// `GET /api/v1/show/*path` — proxy an operational show (e.g.
/// `/api/v1/show/ip/route`) to the existing `show` logic by invoking the same
/// binary's `show` subcommand and returning its text output. Re-executing the
/// wrapped `sentinel` preserves the tool paths the show helpers rely on.
async fn get_show(
    State(state): State<Arc<ApiState>>,
    axum::Extension(caller): axum::Extension<Caller>,
    headers: axum::http::HeaderMap,
    UrlPath(path): UrlPath<String>,
) -> Result<Response, ApiError> {
    let words: Vec<String> = path
        .split('/')
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if words.is_empty() {
        return Err(ApiError::bad_request(anyhow!("empty show path")));
    }
    let exe = std::env::current_exe()
        .map_err(|e| ApiError::internal(anyhow!("locating the sentinel binary: {e}")))?;
    // Off the runtime. Running a child process to completion is a blocking wait,
    // and doing it on a worker thread holds that worker for as long as the child
    // lives. A console opening a section asks for every live-state pane on it at
    // once, so a handful of panes was enough to hold every worker there was —
    // and then a sign-in, or a hint, or the next page simply never got an
    // answer. The API looked hung under exactly the load it is built for.
    let config_path = state.config_path.clone();
    let disclosure = show_disclosure(&caller, &headers);
    let out = tokio::task::spawn_blocking(move || {
        show_command(&exe, &words, &config_path, disclosure).output()
    })
    .await
    .map_err(|e| ApiError::internal(anyhow!("running show: {e}")))?
    .map_err(|e| ApiError::internal(anyhow!("running show: {e}")))?;
    if !out.status.success() {
        return Err(show_failure(disclosure, &out));
    }
    let body = String::from_utf8_lossy(&out.stdout).into_owned();
    Ok(([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], body).into_response())
}

/// Rendering/redaction happens only AFTER a configuration has parsed. A
/// malformed private revision can therefore put an unknown, historical secret
/// in the child's parser error even when the current config is healthy enough
/// to authenticate a read-only account. A scrubber using today's secret list
/// cannot make that output safe. Account callers receive no failed child
/// output at all; the machine credential retains its existing diagnostics
/// only when an explicit redaction header has not narrowed its disclosure.
fn show_failure(disclosure: Disclosure, output: &std::process::Output) -> ApiError {
    let message = if disclosure == Disclosure::Full {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if stderr.is_empty() {
            "show failed".to_string()
        } else {
            stderr
        }
    } else {
        let exit = output
            .status
            .code()
            .map_or_else(|| "terminated".to_string(), |code| code.to_string());
        format!(
            "Requested observation is unavailable or invalid (collector exit {exit}); \
             check the view path and relevant service or configuration."
        )
    };
    ApiError::bad_request(anyhow!(message))
}

/// The header through which a stack peer asks for this box's `show` output in
/// its redacted form (see [`get_stack_show`]). It can only *add* redaction:
/// combined with the caller's own level by taking the stricter of the two, so
/// no value of it shows anybody more than their token already allows.
const REDACT_HEADER: &str = "x-sentinel-redact";

/// How much of the configuration's secret material a `show` may print for this
/// request — the caller's own level (see [`Disclosure`]), made stricter by
/// [`REDACT_HEADER`] when it is present.
///
/// The rule this enforces, for every door the configuration is read through:
/// a read-only account sees no secret at all, and no account — read-write
/// included — ever sees the machine credential, because that credential is
/// what the pair's members accept from each other and has no account to
/// withdraw. The method
/// gate in [`require_token`] cannot express either half: both are GETs.
fn show_disclosure(caller: &Caller, headers: &axum::http::HeaderMap) -> Disclosure {
    let own = Disclosure::for_caller(caller.user.as_deref(), caller.permission);
    let asked = headers.get(REDACT_HEADER).map(|v| {
        Disclosure::from_env_value(Some(std::ffi::OsStr::new(v.to_str().unwrap_or("secrets"))))
    });
    own.max(asked.unwrap_or(Disclosure::Full))
}

/// The `sentinel show …` child a `GET /api/v1/show/*` runs.
fn show_command(
    exe: &Path,
    words: &[String],
    config_path: &Path,
    disclosure: Disclosure,
) -> std::process::Command {
    let mut command = std::process::Command::new(exe);
    command
        .arg("show")
        .args(words)
        // The API can be pointed at a config other than the built-in path,
        // and every `show` it proxies has to read that same file — otherwise
        // the console serves one firewall's configuration and shows
        // another's, which renders as a page full of "nothing configured".
        .env("SENTINEL_CONFIG", config_path);
    // Never inherited: whatever this process was started with says nothing
    // about who is asking now, so the variable is set or removed every time.
    match disclosure.env_value() {
        Some(level) => command.env(redact::ENV, level),
        None => command.env_remove(redact::ENV),
    };
    command
}

/// `POST /api/v1/configure` — run configuration commands.
///
/// The body is the same **CLI** the operator types, one command per line, and it
/// is run through the same `sentinel configure` the terminal runs. That is the
/// point: the console does not assemble a config document out of form fields —
/// it emits the identical verbs, so every validator, refusal and warning that
/// guards a typed command guards a clicked one, and there is no second grammar
/// to drift.
///
/// The complete batch is validated before any write. `commit` begins the
/// common provisional management transaction; a trailing `save` is accepted
/// for CLI-style clients. Only configuration verbs are accepted: operational
/// commands and arbitrary export paths cannot escape the transaction boundary.
/// Refusals preserve the whole batch and are returned as HTTP 400 plus the
/// validation output, with no partial application.
async fn post_configure(
    State(state): State<Arc<ApiState>>,
    axum::Extension(caller): axum::Extension<Caller>,
    body: String,
) -> Result<Json<Value>, ApiError> {
    if body.len() > 256 * 1024 {
        return Err(ApiError::bad_request(anyhow!(
            "configuration script too large"
        )));
    }
    tokio::task::spawn_blocking(move || -> Result<Json<Value>, ApiError> {
        // Downloads and lookups first, outside the lock (audit §5.5): the
        // batch run once on a scratch session only to learn what the
        // candidate will name. The real run below, under the lock, decides.
        if state.apply.enabled && body.lines().any(|line| line.trim() == "commit") {
            prefetch_configure_groups(&state, &body);
        }
        // Nothing minted by an earlier request on this worker thread is ours.
        let _ = session::take_generated();
        let _transaction = system::apply_lock().map_err(ApiError::internal)?;
        let _file = system::lock_config_at(&state.config_path.with_extension("configure.lock")).map_err(ApiError::internal)?;
        let mut candidate = if state.apply.enabled {
            session::Session::load_live(&state.config_path)
        } else {
            session::Session::load(&state.config_path)
        }.map_err(ApiError::internal)?;
        let mut commit = false;
        for (index, line) in body.lines().enumerate() {
            let words = match repl::split_line(line) {
                Ok(words) => words,
                Err(error) => return Err(ApiError::bad_request(anyhow!("line {} refused: {error:#}", index + 1))),
            };
            let args: Vec<&str> = words.iter().map(String::as_str).collect();
            let result = match args.as_slice() {
                [] => Ok(()),
                ["set", rest @ ..] => candidate.set(rest),
                ["delete", rest @ ..] => candidate.delete(rest),
                ["rollback", revision] => (|| {
                    let revision = revision.parse::<usize>()?;
                    let content = crate::archive::read_revision(&state.config_path, revision)?;
                    candidate.replace_candidate(Appliance::from_toml(&content)?);
                    Ok(())
                })(),
                ["commit"] => { commit = true; Ok(()) },
                ["save"] => Ok(()),
                _ => Err(anyhow!("only set, delete, rollback, commit and save are accepted by the management configuration endpoint")),
            };
            if let Err(error) = result {
                return Err(ApiError::bad_request(anyhow!("line {} refused: {error:#}", index + 1)));
            }
        }
        // Asked before the commit consumes the candidate: a routing change that
        // restarts wren is said in the console as it is on the CLI.
        let routing = candidate.routing_restart_warning();
        // A key or seed `generate` minted for this batch. Returned once, and
        // only by the response that committed it: a validation run's values
        // are never stored, so handing them out would hand out nothing.
        let generated = session::take_generated();
        let appliance = match candidate.commit() {
            Ok(value) => value,
            Err(error) => return Err(ApiError::bad_request(error)),
        };
        // A validation-only response must not promise that an unsafe candidate
        // can be admitted by the subsequent commit request.
        crate::admission::check_saved(&state.config_path, state.apply.enabled, &appliance)
            .map_err(ApiError::bad_request)?;
        let mut warnings = configuration_advisories(&appliance);
        warnings.extend(routing);
        let mut response = if commit { management_replace(&state, &caller, appliance)?.0 } else { json!({}) };
        if commit && state.apply.enabled {
            // The session showed every rule the boot ran as before the way it is
            // written, and it committed: each was fixed (see `boot_fallback`).
            crate::boot_fallback::clear_legacy();
        }
        response["ok"] = json!(true);
        if commit && !generated.is_empty() {
            response["generated"] = json!(generated);
        }
        response["output"] = json!(if response.get("pending").is_some() { "commit ok; provisional application started; confirmation required" } else if commit { "commit ok; configuration applied and saved" } else { "validation ok; nothing applied" });
        Ok(Json(with_configuration_advisories(response, &warnings)))
    }).await.map_err(|e|ApiError::internal(anyhow!("configuration task: {e}")))?
}

/// The groups a `/configure` batch's candidate names, fetched before the
/// lock: the batch's firewall-group lines are replayed on a scratch session
/// that is never committed (only those, so no other setter — a key `generate`
/// among them — runs twice). Anything that does not apply is skipped here and
/// refused by the real run.
fn prefetch_configure_groups(state: &ApiState, body: &str) {
    let Ok(mut scratch) = session::Session::load_live(&state.config_path) else {
        return;
    };
    for line in body.lines() {
        let Ok(words) = repl::split_line(line) else {
            continue;
        };
        let args: Vec<&str> = words.iter().map(String::as_str).collect();
        let _ = match args.as_slice() {
            ["set", rest @ ..] if rest.starts_with(&["firewall", "group"]) => scratch.set(rest),
            ["delete", rest @ ..] if rest.starts_with(&["firewall", "group"]) => {
                scratch.delete(rest)
            }
            _ => Ok(()),
        };
    }
    if let Ok(candidate) = scratch.preview() {
        repl::refresh_groups(&candidate);
    }
}

/// `POST /api/v1/clear/*path` — run an operational `clear` command.
///
/// Separate from `show` for the reason the CLI separates them: this changes what
/// the box is doing. Separate from `configure` because it is not configuration —
/// it undoes run-time state a detector created, takes effect at once, and is
/// nowhere in the saved config, so there is nothing to stage or discard.
async fn post_clear(UrlPath(path): UrlPath<String>) -> Result<Response, ApiError> {
    let words: Vec<String> = path
        .split('/')
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if words.is_empty() {
        return Err(ApiError::bad_request(anyhow!("empty clear path")));
    }
    let exe = std::env::current_exe()
        .map_err(|e| ApiError::internal(anyhow!("locating the sentinel binary: {e}")))?;
    let out = tokio::task::spawn_blocking(move || {
        std::process::Command::new(exe)
            .arg("clear")
            .args(&words)
            .output()
    })
    .await
    .map_err(|e| ApiError::internal(anyhow!("running clear: {e}")))?
    .map_err(|e| ApiError::internal(anyhow!("running clear: {e}")))?;
    if !out.status.success() {
        let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(ApiError::bad_request(anyhow!(if msg.is_empty() {
            "clear failed".to_string()
        } else {
            msg
        })));
    }
    let body = String::from_utf8_lossy(&out.stdout).into_owned();
    Ok(([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], body).into_response())
}

/// `POST /api/v1/capture` — capture packets on an interface.
///
/// A `POST` although it reads nothing: it holds a process for as long as the
/// capture runs, and a `GET` that does that is one a browser or a proxy will
/// happily repeat. Bounded by [`capture::Capture`] before anything is run, so
/// the endpoint cannot be asked to hold the connection open indefinitely.
async fn post_capture(Json(req): Json<Value>) -> Result<Response, ApiError> {
    let field = |k: &str| req.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let num = |k: &str, d: u32| req.get(k).and_then(Value::as_u64).unwrap_or(d as u64) as u32;
    let capture = capture::Capture::new(
        &field("interface"),
        &field("filter"),
        num("packets", 50),
        num("seconds", 10),
    )
    .map_err(ApiError::bad_request)?;

    // Blocking work on the async runtime would stall every other request for as
    // long as the capture runs, and the whole point is that it runs for a while.
    let body = tokio::task::spawn_blocking(move || capture::run(&capture))
        .await
        .map_err(|e| ApiError::internal(anyhow!("capture task: {e}")))?
        .map_err(ApiError::bad_request)?;
    Ok(([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], body).into_response())
}

/// `GET /api/v1/lookup/{kind}/{value}` — what is known about a value.
///
/// `asn` gives the holder of an AS number, `ptr` the name behind an address.
/// This is the appliance answering on the console's behalf: the page asks a
/// path on this box and nothing else, so a console served on an isolated
/// network keeps working — the lookup simply reports that nothing is known.
///
/// **Never an error for the caller to handle.** A field hint that turns into a
/// red banner because a registry was slow would be worse than no hint at all,
/// so a failed lookup is a 200 with `known: false`. Only a malformed request —
/// an unknown kind, a value that is not the kind it claims — is a 400.
async fn get_lookup(
    UrlPath((kind, value)): UrlPath<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    // Off the async runtime: this shells out and may wait on a network that is
    // not there, and a management API must not stall its executor for that.
    let answer = tokio::task::spawn_blocking(move || crate::lookup::lookup(&kind, &value))
        .await
        .map_err(|e| ApiError::internal(anyhow!("lookup task: {e}")))?
        .map_err(ApiError::bad_request)?;
    Ok(Json(match answer {
        Some(text) => json!({ "known": true, "answer": text }),
        None => json!({ "known": false }),
    }))
}

/// `GET /api/v1/choices/:kind` — the values this appliance has for a setting.
///
/// `kind` is `timezone`, `keyboard` or `locale`: the three settings whose valid
/// values come from packages that move on their own schedule, which is why the
/// commit-time validator reads them off this filesystem rather than out of a
/// table. The console asks the same question so its picker cannot go stale in a
/// way the validator has not.
///
/// An empty list is a perfectly good answer — a container with no zoneinfo has
/// nothing to offer — and the field it fills is a box you can still type into.
/// Only an unknown `kind` is an error.
async fn get_choices(UrlPath(kind): UrlPath<String>) -> Result<Json<Value>, ApiError> {
    // Off the async runtime: a keymap tree is a few thousand `stat` calls and
    // `locale -a` is a child process, and neither belongs on an executor that
    // is also serving the console.
    let options = tokio::task::spawn_blocking(move || crate::system::choices(&kind))
        .await
        .map_err(|e| ApiError::internal(anyhow!("choices task: {e}")))?
        .map_err(ApiError::bad_request)?;
    Ok(Json(json!({ "options": options })))
}

/// `GET /api/v1/stack` — this appliance and its config-sync peers.
///
/// A "stack" here is exactly the HA relationship the appliance already has: the
/// peers `[system.config-sync]` pushes the running config to, reached with the
/// same shared secret. Nothing new is invented to make a second box appear in
/// the console — if it is a peer, it is a member, and if it is not, the console
/// would be claiming a relationship the appliance does not actually have.
async fn get_stack(State(state): State<Arc<ApiState>>) -> Result<Json<Value>, ApiError> {
    let appliance = state.appliance().map_err(ApiError::internal)?;
    let cs = &appliance.system.config_sync;
    // Whether each peer has what this member committed. A peer that refused a
    // push as a conflict will refuse it every time until an operator decides
    // which change wins, so it is said here rather than only in the journal.
    // Unknown (null) when the outbox cannot be read, never guessed as in sync.
    let sync = tokio::task::spawn_blocking(crate::configsync::peer_states)
        .await
        .ok()
        .and_then(Result::ok);
    let mut members = vec![json!({
        "name": "self",
        "address": null,
        "hostname": system::current_hostname(),
        "reachable": true,
    })];
    for peer in &cs.peers {
        // Reachability is a real request, not a ping: the question the operator
        // has is whether this console can drive that member, and only an
        // authenticated call answers it. curl is blocking; keep it off the
        // async worker or two single-vCPU peers polling each other's stack view
        // can occupy their only workers and mutually time out.
        let (hostname, reachable) = match cs.secret.as_deref() {
            Some(secret) => {
                let cs = cs.clone();
                let peer = peer.clone();
                let peer_label = peer.clone();
                let secret = secret.to_string();
                match tokio::task::spawn_blocking(move || peer_get(&cs, &peer, "status", &secret))
                    .await
                {
                    Ok(Ok(body)) => (
                        serde_json::from_str::<Value>(&body)
                            .ok()
                            .and_then(|v| v.get("hostname")?.as_str().map(str::to_string)),
                        true,
                    ),
                    Ok(Err(e)) => {
                        eprintln!("warning: config-sync peer {peer_label} status failed: {e:#}");
                        (None, false)
                    }
                    Err(e) => {
                        eprintln!("warning: config-sync peer {peer_label} status task failed: {e}");
                        (None, false)
                    }
                }
            }
            None => (None, false),
        };
        members.push(json!({
            "name": peer,
            "address": peer,
            "hostname": hostname,
            "reachable": reachable,
            "sync": sync.as_ref().map(|states| states.get(peer).copied().unwrap_or("in-sync")),
        }));
    }
    Ok(Json(json!({
        "members": members,
        "secret": cs.secret.is_some(),
    })))
}

/// `GET /api/v1/stack/:member/show/*path` — a peer's `show` output, proxied.
///
/// Proxied rather than fetched by the browser: the console is served by one
/// appliance and a peer's management port is usually not reachable from wherever
/// the operator's browser is — and making it reachable, with its own token, is a
/// worse security posture than one pane forwarding an already-authenticated
/// request over the link the two boxes already trust each other on.
async fn get_stack_show(
    State(state): State<Arc<ApiState>>,
    UrlPath((member, path)): UrlPath<(String, String)>,
) -> Result<Response, ApiError> {
    let endpoint = stack_show_endpoint(&path).map_err(ApiError::bad_request)?;
    let appliance = state.appliance().map_err(ApiError::internal)?;
    let cs = &appliance.system.config_sync;
    if !cs.peers.contains(&member) {
        return Err(ApiError::bad_request(anyhow!(
            "{member} is not a stack member"
        )));
    }
    let secret = cs
        .secret
        .as_deref()
        .ok_or_else(|| ApiError::bad_request(anyhow!("no config-sync secret is set")))?;
    let cs = cs.clone();
    let peer = member.clone();
    let secret = secret.to_string();
    // This request reaches the peer with the machine credential — the one
    // token that is shown everything — whoever asked here. So the peer is
    // asked for its redacted form, and what comes back is scrubbed of every
    // secret this box knows as well: an HA pair shares most of its secrets
    // (the credential itself first), and a peer too old to honour the header
    // must not be the way a read-only account reads them.
    let local_secrets = redact::secret_values(&appliance);
    let body =
        tokio::task::spawn_blocking(move || peer_get_redacted(&cs, &peer, &endpoint, &secret))
            .await
            .map_err(|e| ApiError::internal(anyhow!("peer request task failed: {e}")))?
            .map_err(|e| ApiError::bad_request(anyhow!("{member}: {e}")))?;
    let body = redact::scrub_text(&body, &local_secrets);
    Ok(([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], body).into_response())
}

async fn get_stack_telemetry(
    State(state): State<Arc<ApiState>>,
    UrlPath(member): UrlPath<String>,
) -> Result<Response, ApiError> {
    stack_observation(state, member, "telemetry/snapshot").await
}

async fn get_stack_health(
    State(state): State<Arc<ApiState>>,
    UrlPath(member): UrlPath<String>,
) -> Result<Response, ApiError> {
    stack_observation(state, member, "system/health").await
}

/// Fixed read-only capabilities, never a caller-supplied URL/path. A browser
/// uses its own local session; only the server uses the pinned machine link.
/// Peer errors are 502, not 401: losing peer trust must not log out a valid
/// local session. Older peers without these endpoints remain unavailable.
async fn stack_observation(
    state: Arc<ApiState>,
    member: String,
    endpoint: &'static str,
) -> Result<Response, ApiError> {
    let appliance = state.appliance().map_err(ApiError::internal)?;
    let cs = &appliance.system.config_sync;
    if !cs.peers.contains(&member) {
        return Err(ApiError::bad_request(anyhow!(
            "not a configured stack member"
        )));
    }
    let secret = cs
        .secret
        .clone()
        .ok_or_else(|| ApiError::bad_request(anyhow!("no config-sync secret is set")))?;
    let cs = cs.clone();
    let secrets = redact::secret_values(&appliance);
    let body = tokio::task::spawn_blocking(move || {
        peer_get_redacted(&cs, &member, endpoint, &secret)
    }).await.map_err(|_| ApiError::new(StatusCode::BAD_GATEWAY, anyhow!("peer request failed")))?
        .map_err(|_| ApiError::new(StatusCode::BAD_GATEWAY, anyhow!("Selected member observations unavailable; check its connection, TLS trust and software version")))?;
    // Scrub string leaves, not serialized JSON: a credential containing quotes
    // must not evade redaction or turn a valid response into malformed JSON.
    let mut value: Value = serde_json::from_str(&body).map_err(|_| {
        ApiError::new(
            StatusCode::BAD_GATEWAY,
            anyhow!("invalid peer observations"),
        )
    })?;
    scrub_observation(&mut value, &secrets);
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(value)).into_response())
}

fn scrub_observation(value: &mut Value, secrets: &[String]) {
    match value {
        Value::String(text) => *text = redact::scrub_text(text, secrets),
        Value::Array(values) => values
            .iter_mut()
            .for_each(|v| scrub_observation(v, secrets)),
        Value::Object(values) => values
            .values_mut()
            .for_each(|v| scrub_observation(v, secrets)),
        _ => {}
    }
}

/// The peer endpoint for a proxied `show`, rebuilt from validated words.
///
/// Never the caller's path as given: curl resolves dot segments before it
/// sends (`show/../config/document` is `config/document` by the time it
/// leaves), and the request carries the machine credential, so a forwarded
/// `..` was a read-only account fetching the peer's full document. Each word
/// must be a plain `show` word — letters, digits and `. _ : -`, which covers
/// interface names, addresses and counts — and never `.` or `..`. Axum has
/// already percent-decoded the path, so `%2e%2e` arrives here as `..` and an
/// encoded slash as a separator; a `%` that survives decoding is refused by
/// the charset like any other stray byte.
fn stack_show_endpoint(path: &str) -> anyhow::Result<String> {
    let words: Vec<&str> = path.split('/').filter(|w| !w.is_empty()).collect();
    anyhow::ensure!(!words.is_empty(), "empty show path");
    for word in &words {
        anyhow::ensure!(
            !matches!(*word, "." | "..")
                && word
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '-')),
            "{word:?} is not a show word"
        );
    }
    Ok(format!("show/{}", words.join("/")))
}

/// One authenticated `GET` against a peer's API — HTTPS with the peer's TLS key
/// pinned (H3), the same transport the config-sync push uses.
fn peer_get(
    cs: &crate::config::ConfigSync,
    peer: &str,
    path: &str,
    secret: &str,
) -> anyhow::Result<String> {
    let authority = crate::net::configsync_authority(peer);
    let pin = crate::net::peer_pin(cs, &authority)?;
    let url = format!("https://{authority}/api/v1/{path}");
    system::curl_get(&url, secret, 5, Some(&pin))
}

/// [`peer_get`], asking the peer to withhold every secret ([`REDACT_HEADER`]).
fn peer_get_redacted(
    cs: &crate::config::ConfigSync,
    peer: &str,
    path: &str,
    secret: &str,
) -> anyhow::Result<String> {
    let authority = crate::net::configsync_authority(peer);
    let pin = crate::net::peer_pin(cs, &authority)?;
    let url = format!("https://{authority}/api/v1/{path}");
    let level = Disclosure::NoSecrets.env_value().unwrap_or("secrets");
    system::curl_get_with_header(
        &url,
        secret,
        &format!("{REDACT_HEADER}: {level}"),
        5,
        Some(&pin),
    )
}

// ---- operational helpers -------------------------------------------------

/// `systemctl is-active <unit>` → `active`/`inactive`/… (best-effort text).
fn service_state(unit: &str) -> String {
    match std::process::Command::new(system::bin("systemctl"))
        .args(["is-active", unit])
        .output()
    {
        Ok(o) => String::from_utf8_lossy(&o.stdout).trim().to_string(),
        Err(_) => "unknown".to_string(),
    }
}

/// The `ip -brief address show` lines — the same view `show interfaces` renders.
fn brief_interfaces() -> Vec<String> {
    match std::process::Command::new(system::bin("ip"))
        .args(["-brief", "address", "show"])
        .output()
    {
        Ok(o) => String::from_utf8_lossy(&o.stdout)
            .lines()
            .map(|l| l.trim_end().to_string())
            .collect(),
        Err(_) => Vec::new(),
    }
}

// ---- token handling ------------------------------------------------------

/// Load the bearer token: `$SENTINEL_API_TOKEN` wins; else read `path`; else
/// generate a fresh token and write it 0600. The token never lives in the image
/// — it is minted into the persistent state dir on first run.
pub fn load_or_create_token(path: &Path) -> Result<String> {
    if let Ok(env) = std::env::var("SENTINEL_API_TOKEN") {
        let env = env.trim();
        if !env.is_empty() {
            return Ok(env.to_string());
        }
    }
    if path.exists() {
        let existing = std::fs::read_to_string(path)
            .with_context(|| format!("reading the API token {}", path.display()))?;
        let existing = existing.trim();
        if !existing.is_empty() {
            return Ok(existing.to_string());
        }
    }
    let token = generate_machine_token()?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    // Create with 0600 from the outset (no world-readable window between
    // create and chmod).
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("creating the API token {}", path.display()))?;
    use std::io::Write;
    f.write_all(token.as_bytes())
        .with_context(|| format!("writing the API token {}", path.display()))?;
    // Record that this token is Sentinel's own (see machine_token_disposition).
    let marker = minted_marker(path);
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&marker)
        .and_then(|mut m| m.write_all(minted_digest(&token).as_bytes()))
        .with_context(|| format!("recording the API token {}", marker.display()))?;
    Ok(token)
}

/// A fresh 256-bit token, URL-safe base64 (no padding) — plenty of entropy for a
/// bearer secret, and safe to paste into an `Authorization` header.
pub(crate) fn generate_machine_token() -> Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes).map_err(|e| anyhow!("generating a token: {e}"))?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
}

/// Where Sentinel records that it minted the machine token at `token`: the
/// SHA-256 of the token it wrote, beside it, root-only.
pub(crate) fn minted_marker(token: &Path) -> PathBuf {
    token.with_extension("minted")
}

/// The marker's content for `token`.
pub(crate) fn minted_digest(token: &str) -> String {
    ring::digest::digest(&ring::digest::SHA256, token.as_bytes())
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// What to do with the machine token file (CTRL-01, CTRL-07).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum TokenDisposition {
    /// Minted by Sentinel and recorded so: keep it.
    Keep,
    /// Not recorded (minted by an earlier release, or placed by hand) and not
    /// a config-sync secret: keep it and record it.
    Adopt,
    /// A config-sync secret an earlier release installed — the current one, or
    /// one any archived configuration names: replace it with a fresh token.
    Replace,
}

/// Decide what to do with machine token `current`.
///
/// Earlier releases *wrote the config-sync secret into the machine token
/// file*, so the operator-chosen shared string was the full-access local
/// bearer, and deleting or changing the secret later left it there, still
/// valid. Provenance is tracked explicitly: Sentinel records the digest of
/// every token it mints ([`minted_marker`]). A token that matches its record
/// is kept. One that does not is replaced if it is the configured secret or
/// appears in an archived configuration (`mentioned`, asked only then) — a
/// secret, current or removed — and otherwise adopted: an earlier release
/// minted it, or an operator put it there, and neither is a reason to break
/// the automation that uses it.
pub(crate) fn machine_token_disposition(
    current: &str,
    configured: Option<&str>,
    minted: Option<&str>,
    mentioned: impl FnOnce() -> bool,
) -> TokenDisposition {
    if configured.is_some_and(|secret| ct_eq(current.as_bytes(), secret.as_bytes())) {
        return TokenDisposition::Replace;
    }
    if minted.is_some_and(|digest| ct_eq(digest.as_bytes(), minted_digest(current).as_bytes())) {
        return TokenDisposition::Keep;
    }
    if mentioned() {
        return TokenDisposition::Replace;
    }
    TokenDisposition::Adopt
}

/// Whether `name` is a valid account name — the same POSIX-ish shape a
/// configured `[[system.login]]` must have (letter or `_`, then letters / digits
/// / `-` / `_`, at most 32). Used to gate any use of a request-supplied username
/// as a filename: it admits no `/`, no `.`, and nothing empty, so it cannot name
/// a path outside the tokens directory.
fn valid_account_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 32 {
        return false;
    }
    let mut chars = name.chars();
    let ok_first = chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
    ok_first && chars.all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Constant-time byte comparison (length is allowed to leak; the content is
/// not). Prevents a timing side-channel on the token check.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

// ---- local operational signed updates -----------------------------------

fn update_error(error: crate::update_jobs::Error) -> ApiError {
    use crate::update_jobs::Code;
    let status = match error.0 {
        Code::InvalidRequest => StatusCode::BAD_REQUEST,
        Code::NotFound => StatusCode::NOT_FOUND,
        Code::StateUnavailable | Code::WorkerUnavailable => StatusCode::SERVICE_UNAVAILABLE,
        _ => StatusCode::CONFLICT,
    };
    // Do NOT forward an engine anyhow chain, URL, path, HTTP upstream body or
    // stderr. Upstream entitlement401 must not sign a management user out.
    ApiError {
        status,
        message: error.0.message().into(),
        retry_after: None,
    }
}

async fn get_updates(
    State(state): State<Arc<ApiState>>,
    axum::Extension(caller): axum::Extension<Caller>,
) -> Result<Response, ApiError> {
    let view = state.updates.observe(
        state.config_path.clone(),
        state.apply.enabled,
        caller.permission.may_write(),
    );
    Ok((
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::RETRY_AFTER, "1"),
        ],
        Json(view),
    )
        .into_response())
}

async fn get_update_job(
    State(state): State<Arc<ApiState>>,
    UrlPath(id): UrlPath<String>,
) -> Result<Response, ApiError> {
    let result = state
        .updates
        .job(state.config_path.clone(), state.apply.enabled, &id)
        .map_err(update_error)?;
    Ok((
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::RETRY_AFTER, "1"),
        ],
        Json(result),
    )
        .into_response())
}

fn normalized_authority(value: &str, scheme: &str) -> Option<(String, u16)> {
    use std::str::FromStr;
    if value.contains('@') || value.chars().any(char::is_control) {
        return None;
    }
    let authority = axum::http::uri::Authority::from_str(value).ok()?;
    let port = if authority.port().is_some() {
        authority.port_u16()?
    } else {
        if scheme == "https" { 443 } else { 80 }
    };
    Some((authority.host().to_ascii_lowercase(), port))
}

fn update_request(
    headers: &axum::http::HeaderMap,
    uri: &axum::http::Uri,
    tls: bool,
    body: &[u8],
) -> Result<crate::update_jobs::Request, ApiError> {
    let denied = || {
        ApiError::new(
            StatusCode::FORBIDDEN,
            anyhow!("cross-origin update requests are refused"),
        )
    };
    if headers.get_all(header::CONTENT_TYPE).iter().count() != 1
        || !headers
            .get(header::CONTENT_TYPE)
            .and_then(|h| h.to_str().ok())
            .is_some_and(|value| {
                value
                    .split(';')
                    .next()
                    .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("application/json"))
            })
    {
        return Err(ApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            anyhow!("update requests require application/json"),
        ));
    }
    if headers.get_all("sec-fetch-site").iter().count() > 1
        || headers.get("sec-fetch-site").is_some_and(|v| {
            v.to_str()
                .map_or(true, |s| !matches!(s, "same-origin" | "same-site" | "none"))
        })
    {
        return Err(denied());
    }
    if headers.get_all(header::ORIGIN).iter().count() > 1 {
        return Err(denied());
    }
    if let Some(origin) = headers.get(header::ORIGIN) {
        let value = origin.to_str().map_err(|_| denied())?;
        let origin: axum::http::Uri = value.parse().map_err(|_| denied())?;
        let scheme = if tls { "https" } else { "http" };
        if origin.scheme_str() != Some(scheme)
            || origin.path_and_query().is_some_and(|p| p.as_str() != "/")
        {
            return Err(denied());
        }
        let actual = if headers.get_all(header::HOST).iter().count() == 1 {
            normalized_authority(
                headers
                    .get(header::HOST)
                    .and_then(|h| h.to_str().ok())
                    .ok_or_else(denied)?,
                scheme,
            )
        } else if headers.get_all(header::HOST).iter().count() == 0 {
            uri.authority()
                .and_then(|v| normalized_authority(v.as_str(), scheme))
        } else {
            return Err(denied());
        };
        if actual.is_none()
            || origin
                .authority()
                .and_then(|v| normalized_authority(v.as_str(), scheme))
                != actual
            || uri
                .authority()
                .is_some_and(|v| normalized_authority(v.as_str(), scheme) != actual)
            || uri.scheme_str().is_some_and(|v| v != scheme)
        {
            return Err(denied());
        }
    }
    if body.len() > 4096 {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            anyhow!("update request exceeds4096 bytes"),
        ));
    }
    serde_json::from_slice(body).map_err(|_| {
        update_error(crate::update_jobs::Error(
            crate::update_jobs::Code::InvalidRequest,
        ))
    })
}

async fn post_update_check(
    State(state): State<Arc<ApiState>>,
    axum::Extension(caller): axum::Extension<Caller>,
    headers: axum::http::HeaderMap,
    uri: axum::http::Uri,
    body: axum::body::Bytes,
) -> Result<Response, ApiError> {
    post_update(
        state,
        caller,
        headers,
        uri,
        body,
        crate::update_jobs::Action::Check,
    )
    .await
}
async fn post_update_stage(
    State(state): State<Arc<ApiState>>,
    axum::Extension(caller): axum::Extension<Caller>,
    headers: axum::http::HeaderMap,
    uri: axum::http::Uri,
    body: axum::body::Bytes,
) -> Result<Response, ApiError> {
    post_update(
        state,
        caller,
        headers,
        uri,
        body,
        crate::update_jobs::Action::Stage,
    )
    .await
}
async fn post_update(
    state: Arc<ApiState>,
    caller: Caller,
    headers: axum::http::HeaderMap,
    uri: axum::http::Uri,
    body: axum::body::Bytes,
    action: crate::update_jobs::Action,
) -> Result<Response, ApiError> {
    if !caller.permission.may_write() {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            anyhow!("read-only accounts cannot run updates"),
        ));
    }
    let request = update_request(&headers, &uri, state.tls_pin.is_some(), &body)?;
    crate::update_jobs::validate_request(action, &request).map_err(update_error)?;
    let permit = match state.updates.admit() {
        Ok(permit) => permit,
        Err(error) => {
            return Ok((
                [
                    (header::CACHE_CONTROL, "no-store"),
                    (header::RETRY_AFTER, "1"),
                ],
                update_error(error),
            )
                .into_response());
        }
    };
    // Only bounded admission runs here. The actual network/writer lifecycle is
    // independent of this request, Tokio task, browser and API process.
    let admission = tokio::task::spawn_blocking(move || {
        // The blocking task, not this request or its timeout, owns capacity.
        let _permit = permit;
        let result =
            crate::update_jobs::submit(&state.config_path, state.apply.enabled, action, &request);
        state.updates.invalidate();
        result
    });
    let job = tokio::time::timeout(std::time::Duration::from_secs(30), admission)
        .await
        .map_err(|_| {
            update_error(crate::update_jobs::Error(
                crate::update_jobs::Code::WorkerUnavailable,
            ))
        })?
        .map_err(|_| {
            update_error(crate::update_jobs::Error(
                crate::update_jobs::Code::WorkerUnavailable,
            ))
        })?
        .map_err(update_error)?;
    Ok((
        StatusCode::ACCEPTED,
        [
            (
                header::LOCATION,
                format!("/api/v1/system/updates/jobs/{}", job.id),
            ),
            (header::CACHE_CONTROL, "no-store".into()),
        ],
        Json(job),
    )
        .into_response())
}

// ---- error type ----------------------------------------------------------

/// A handler error rendered as `{"error": <message>}` with a status code. The
/// message is the full anyhow context chain, so a `PUT` of a bad config returns
/// the same validation error text the CLI prints.
#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    message: String,
    /// Seconds a throttled client should wait (`Retry-After`).
    retry_after: Option<u64>,
}

impl ApiError {
    fn bad_request(e: anyhow::Error) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: format!("{e:#}"),
            retry_after: None,
        }
    }

    fn internal(e: anyhow::Error) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: format!("{e:#}"),
            retry_after: None,
        }
    }

    /// A refusal that has to name its own status: signing in distinguishes
    /// "that is not a login" (401) from "that is a login with no management
    /// access" (403), and the difference is the whole of what an operator does
    /// next.
    fn new(status: StatusCode, e: anyhow::Error) -> Self {
        Self {
            status,
            message: format!("{e:#}"),
            retry_after: None,
        }
    }

    fn with_retry_after(mut self, seconds: u64) -> Self {
        self.retry_after = Some(seconds);
        self
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        // The CLI's `curl -f` discards the body, so a 500's reason (a failed
        // live apply during pairing, say) reached nobody. The message is the
        // one already sent to the authenticated caller.
        if self.status.is_server_error() {
            eprintln!("api: HTTP {}: {}", self.status.as_u16(), self.message);
        }
        let mut response = (self.status, Json(json!({ "error": self.message }))).into_response();
        if let Some(seconds) = self.retry_after {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, header::HeaderValue::from(seconds));
        }
        response
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{Body, to_bytes};
    use axum::http::Request;
    use tower::ServiceExt;

    const TOKEN: &str = "test-token-abc123";
    /// The config-sync secret of the test pairs: strong enough to be admitted.
    const PEER_SECRET: &str = "67d0a04c9e6010954873106342dc89c03a00430a29f5eb5295e33894d03ab07d";

    // Dedicated failed-show disclosure regressions reuse this module's real
    // account/HTTPS fixtures rather than introducing a second auth setup.
    include!("api_show_disclosure_tests.rs");
    // P0-5a/P0-5b: secrets survive every read-then-write door (audit 2026-11-27).
    include!("api_secret_writeback_tests.rs");

    fn observer_context_fixture() -> crate::update_jobs::Snapshot {
        crate::update_jobs::Snapshot {
            boot_id: "12345678-1234-1234-1234-123456789abc".into(),
            mutation_epoch: "9".repeat(64),
            config_revision: "f".repeat(64),
            public_key_sha256: "b".repeat(64),
            release: "2.0.1".into(),
            slot: "sentinel-a".into(),
            verity: "c".repeat(64),
            selected_entry: "sentinel-a.efi".into(),
            next_entry: "sentinel-a.efi".into(),
            uki_sha256: "d".repeat(64),
            verity_guid: "22222222-2222-2222-2222-222222222222".into(),
            store_guid: "33333333-3333-3333-3333-333333333333".into(),
            permanent: true,
        }
    }

    #[tokio::test]
    async fn update_observer_real_routes_bound_poll_flood_and_recheck_readonly_revocation() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Mutex, mpsc};
        for phase in [
            "bootctl",
            "partition-guid",
            "public-key",
            "uki-hash",
            "config-read",
        ] {
            let path = temp_config();
            let original = "[system]\nhostname=\"observer-route\"\n[[system.group]]\nname=\"viewers\"\npermission=\"read-only\"\n[[system.login]]\nusername=\"viewer\"\ngroup=\"viewers\"\n";
            std::fs::write(&path, original).unwrap();
            let state = state(path.clone());
            let credential = open_test_session(&state, "viewer");
            let calls = Arc::new(AtomicUsize::new(0));
            let counted = Arc::clone(&calls);
            let (entered, started) = mpsc::channel();
            let (release, released) = mpsc::channel();
            let released = Mutex::new(released);
            state.updates.set_fixture_collector(Arc::new(move || {
                counted.fetch_add(1, Ordering::SeqCst);
                entered.send(()).unwrap();
                released
                    .lock()
                    .unwrap()
                    .recv_timeout(std::time::Duration::from_secs(10))
                    .unwrap();
                let mut value =
                    crate::update_jobs::unavailable_status(crate::update_jobs::Code::Busy);
                value.unavailable = None;
                value.generation = Some("1".repeat(64));
                value.mutation_context = Some(observer_context_fixture());
                value.can_check = true;
                value.can_stage = true;
                Ok(value)
            }));
            let app = router(Arc::clone(&state));
            // Discard the initiating response. It cannot own/cancel the probe.
            drop(
                app.clone()
                    .oneshot(get("/api/v1/system/updates", Some(TOKEN)))
                    .await
                    .unwrap(),
            );
            started
                .recv_timeout(std::time::Duration::from_secs(2))
                .unwrap();
            for _ in 0..100 {
                let reply = app
                    .clone()
                    .oneshot(get("/api/v1/system/updates", Some(&credential)))
                    .await
                    .unwrap();
                assert_eq!(reply.status(), StatusCode::OK, "{phase}");
                assert_eq!(reply.headers()[header::CACHE_CONTROL], "no-store");
                let body: Value =
                    serde_json::from_slice(&to_bytes(reply.into_body(), 65536).await.unwrap())
                        .unwrap();
                assert_eq!(body["observation"]["state"], "initializing", "{phase}");
                assert_eq!(body["can_stage"], false);
                assert!(body["mutation_context"].is_null());
            }
            assert_eq!(calls.load(Ordering::SeqCst), 1, "{phase}");
            release.send(()).unwrap();
            tokio::time::timeout(std::time::Duration::from_secs(2), async {
                loop {
                    let reply = app
                        .clone()
                        .oneshot(get("/api/v1/system/updates", Some(TOKEN)))
                        .await
                        .unwrap();
                    let body: Value =
                        serde_json::from_slice(&to_bytes(reply.into_body(), 65536).await.unwrap())
                            .unwrap();
                    if body["observation"]["state"] == "fresh" {
                        assert!(body["mutation_context"].is_object());
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
            })
            .await
            .unwrap();
            let reply = app
                .clone()
                .oneshot(get("/api/v1/system/updates", Some(&credential)))
                .await
                .unwrap();
            let body = to_bytes(reply.into_body(), 65536).await.unwrap();
            let value: Value = serde_json::from_slice(&body).unwrap();
            assert!(value["mutation_context"].is_null());
            assert_eq!(value["can_check"], false);
            assert!(!String::from_utf8_lossy(&body).contains(&"f".repeat(64)));
            std::fs::write(&path, "[system]\nhostname=\"observer-route\"\n").unwrap();
            let refused = app
                .oneshot(get("/api/v1/system/updates", Some(&credential)))
                .await
                .unwrap();
            assert_eq!(refused.status(), StatusCode::UNAUTHORIZED, "{phase}");
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
        }
    }

    #[tokio::test]
    async fn update_observer_post_contention_is_rejected_before_offbox_admission_or_any_probe() {
        let path = seed("admission-route");
        let saved = std::fs::read(&path).unwrap();
        let state = state(path.clone());
        let _permit = state.updates.admit().unwrap();
        let app = router(Arc::clone(&state));
        for action in ["check", "stage"] {
            let request = crate::update_jobs::Request {
                request_id: "e".repeat(64),
                expected_generation: "0".repeat(64),
                expected: observer_context_fixture(),
                offer_id: (action == "stage").then(|| "a".repeat(64)),
            };
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(format!("/api/v1/system/updates/{action}"))
                        .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(serde_json::to_vec(&request).unwrap()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::CONFLICT);
            assert_eq!(response.headers()[header::RETRY_AFTER], "1");
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            let text =
                String::from_utf8(to_bytes(response.into_body(), 4096).await.unwrap().to_vec())
                    .unwrap();
            assert!(
                text.contains("A configuration writer or update operation is busy"),
                "{text}"
            );
        }
        assert_eq!(std::fs::read(&path).unwrap(), saved);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    fn update_fixture_body() -> Vec<u8> {
        serde_json::to_vec(&json!({"request_id":"a".repeat(64),"expected_generation":"0".repeat(64),
            "expected":{"boot_id":"12345678-1234-1234-1234-123456789abc","mutation_epoch":"9".repeat(64),"config_revision":"1".repeat(64),
                "public_key_sha256":"2".repeat(64),"release":"2.0.1","slot":"sentinel-a","verity":"3".repeat(64),
                "selected_entry":"sentinel-a.efi","next_entry":"sentinel-a.efi","uki_sha256":"4".repeat(64),"permanent":true,
                "verity_guid":"22222222-2222-2222-2222-222222222222","store_guid":"33333333-3333-3333-3333-333333333333"}})).unwrap()
    }

    #[tokio::test]
    async fn update_observer_malformed_context_is_refused_before_a_busy_admission_probe() {
        let state = state(seed("updates-prevalidation"));
        let _permit = state.updates.admit().unwrap();
        let app = router(Arc::clone(&state));
        // Stage must name a reviewed offer. A held permit must not hide this
        // schema error behind Busy or dispatch a background probe.
        let reply = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/system/updates/stage")
                    .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(update_fixture_body()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(reply.status(), StatusCode::BAD_REQUEST);
        assert!(
            body_string(reply)
                .await
                .contains("Malformed local update request")
        );
    }

    #[tokio::test]
    async fn update_jobs_api_auth_and_offbox_boundary_preserve_fixture_config() {
        let path = seed("updates-offbox");
        let before = std::fs::read(&path).unwrap();
        let app = router(state(path.clone()));
        for uri in [
            "/api/v1/system/updates",
            "/api/v1/system/updates/jobs/unknown",
        ] {
            assert_eq!(
                app.clone().oneshot(get(uri, None)).await.unwrap().status(),
                StatusCode::UNAUTHORIZED
            );
        }
        let response = app
            .clone()
            .oneshot(get("/api/v1/system/updates", Some(TOKEN)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let body: Value = serde_json::from_str(&body_string(response).await).unwrap();
        assert_eq!(body["unavailable"], "unsupported-runtime");
        assert_eq!(body["can_check"], false);
        assert_eq!(body["can_stage"], false);
        assert!(body["mutation_context"].is_null());
        for uri in [
            "/api/v1/system/updates/check",
            "/api/v1/system/updates/stage",
        ] {
            let mut body: Value = serde_json::from_slice(&update_fixture_body()).unwrap();
            if uri.ends_with("/stage") {
                body["offer_id"] = "a".repeat(64).into();
            }
            let body = serde_json::to_vec(&body).unwrap();
            let anonymous = Request::builder()
                .method("POST")
                .uri(uri)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.clone()))
                .unwrap();
            assert_eq!(
                app.clone().oneshot(anonymous).await.unwrap().status(),
                StatusCode::UNAUTHORIZED
            );
            let request = Request::builder()
                .method("POST")
                .uri(uri)
                .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::CONFLICT);
            assert!(body_string(response).await.contains("off-box"));
        }
        assert_eq!(std::fs::read(path).unwrap(), before);
    }

    #[tokio::test]
    async fn update_jobs_readonly_may_observe_but_cannot_check_or_stage() {
        let path = seed("updates-viewer");
        std::fs::write(&path, "[system]\nhostname='updates-viewer'\n[[system.group]]\nname='viewers'\npermission='read-only'\n[[system.login]]\nusername='viewer'\ngroup='viewers'\n").unwrap();
        let before = std::fs::read(&path).unwrap();
        let state = state(path.clone());
        let credential = open_test_session(&state, "viewer");
        let app = router(state);
        assert_eq!(
            app.clone()
                .oneshot(get("/api/v1/system/updates", Some(&credential)))
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        for uri in [
            "/api/v1/system/updates/check",
            "/api/v1/system/updates/stage",
        ] {
            let request = Request::builder()
                .method("POST")
                .uri(uri)
                .header(header::AUTHORIZATION, format!("Bearer {credential}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(update_fixture_body()))
                .unwrap();
            assert_eq!(
                app.clone().oneshot(request).await.unwrap().status(),
                StatusCode::FORBIDDEN
            );
        }
        assert_eq!(std::fs::read(path).unwrap(), before);
    }

    #[test]
    fn update_jobs_origin_policy_uses_actual_tls_and_authority_not_forwarded_headers() {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
        headers.insert(header::HOST, "fw.example:8443".parse().unwrap());
        let uri = "/api/v1/system/updates/check".parse().unwrap();
        let body = update_fixture_body();
        update_request(&headers, &uri, true, &body).unwrap(); // Explicit bearer CLI: absent Origin allowed.
        headers.insert(header::ORIGIN, "https://FW.EXAMPLE:8443".parse().unwrap());
        headers.insert("sec-fetch-site", "same-origin".parse().unwrap());
        update_request(&headers, &uri, true, &body).unwrap();
        for origin in [
            "null",
            "http://fw.example:8443",
            "https://evil.example:8443",
            "https://fw.example:8443/path",
            "https://user@fw.example:8443",
        ] {
            headers.insert(header::ORIGIN, origin.parse().unwrap());
            assert_eq!(
                update_request(&headers, &uri, true, &body)
                    .unwrap_err()
                    .status,
                StatusCode::FORBIDDEN
            );
        }
        headers.insert(header::ORIGIN, "https://evil.example".parse().unwrap());
        headers.insert("x-forwarded-host", "evil.example".parse().unwrap());
        headers.insert("x-forwarded-proto", "https".parse().unwrap());
        assert_eq!(
            update_request(&headers, &uri, true, &body)
                .unwrap_err()
                .status,
            StatusCode::FORBIDDEN
        );
        headers.insert(header::ORIGIN, "https://fw.example:8443".parse().unwrap());
        headers.insert("sec-fetch-site", "cross-site".parse().unwrap());
        assert_eq!(
            update_request(&headers, &uri, true, &body)
                .unwrap_err()
                .status,
            StatusCode::FORBIDDEN
        );
    }

    #[test]
    fn update_jobs_ipv6_h2_origins_and_duplicate_headers_are_strict() {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
        headers.insert(header::ORIGIN, "https://[::1]:8443".parse().unwrap());
        let uri = "https://[::1]:8443/api/v1/system/updates/check"
            .parse()
            .unwrap();
        let body = update_fixture_body();
        update_request(&headers, &uri, true, &body).unwrap();
        headers.insert(header::HOST, "other.example".parse().unwrap());
        assert_eq!(
            update_request(&headers, &uri, true, &body)
                .unwrap_err()
                .status,
            StatusCode::FORBIDDEN
        );
        headers.insert(header::HOST, "[::1]:8443".parse().unwrap());
        headers.append(header::ORIGIN, "https://[::1]:8443".parse().unwrap());
        assert_eq!(
            update_request(&headers, &uri, true, &body)
                .unwrap_err()
                .status,
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn update_jobs_api_rejects_large_nonjson_and_unknown_operational_fields() {
        let app = router(state(seed("updates-schema")));
        for (media, bytes, expected) in [
            (
                "text/plain",
                update_fixture_body(),
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ),
            (
                "application/json",
                vec![b'x'; 4097],
                StatusCode::PAYLOAD_TOO_LARGE,
            ),
            ("application/json", b"{}".to_vec(), StatusCode::BAD_REQUEST),
        ] {
            let request = Request::builder()
                .method("POST")
                .uri("/api/v1/system/updates/check")
                .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
                .header(header::CONTENT_TYPE, media)
                .body(Body::from(bytes))
                .unwrap();
            assert_eq!(
                app.clone().oneshot(request).await.unwrap().status(),
                expected
            );
        }
        let mut body: Value = serde_json::from_slice(&update_fixture_body()).unwrap();
        body["offer_id"] = "a".repeat(64).into();
        for key in [
            "member",
            "allow_unsigned",
            "allow_downgrade",
            "reboot",
            "url",
            "disk",
        ] {
            body[key] = true.into();
            let request = Request::builder()
                .method("POST")
                .uri("/api/v1/system/updates/stage")
                .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap();
            assert_eq!(
                app.clone().oneshot(request).await.unwrap().status(),
                StatusCode::BAD_REQUEST
            );
            body.as_object_mut().unwrap().remove(key);
        }
    }

    /// A throwaway config dir under the temp dir, unique per call.
    fn temp_config() -> PathBuf {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("sentinel-api-test-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("appliance.toml")
    }

    /// Seed a config file with `hostname` and return its path in a fresh dir.
    fn seed(hostname: &str) -> PathBuf {
        let path = temp_config();
        let a = Appliance::from_toml(&format!("[system]\nhostname = \"{hostname}\"\n")).unwrap();
        session::persist_appliance(&a, &path, false).unwrap();
        path
    }

    /// State with apply DISABLED — `PUT` validates + saves but never touches the
    /// live system (no systemctl/networkd in a unit test).
    fn state(config_path: PathBuf) -> Arc<ApiState> {
        // Each fixture represents a separate appliance. A shared directory lets
        // another test's config save/sweep revoke this appliance's live session.
        let tokens_dir = config_path.parent().unwrap().join("tokens");
        Arc::new(ApiState {
            telemetry: Arc::default(),
            updates: Arc::default(),
            token: TOKEN.to_string(),
            token_path: None,
            tls_pin: None,
            config_path,
            apply: Apply::off(),
            tokens_dir,
            directory: Arc::new(ConfiguredServers),
        })
    }

    #[test]
    fn one_appliance_fixture_cannot_sweep_another_appliances_session() {
        let path = temp_config();
        let appliance = Appliance::from_toml(
            "[system]\nhostname=\"viewer-test\"\n[[system.group]]\nname=\"viewers\"\npermission=\"read-only\"\n[[system.login]]\nusername=\"viewer\"\ngroup=\"viewers\"\n",
        ).unwrap();
        session::persist_appliance(&appliance, &path, false).unwrap();
        let first = state(path);
        let credential = open_test_session(&first, "viewer");
        assert!(resolve_caller(&first, &credential).is_some());
        let unrelated = state(seed("another-appliance"));
        sync_user_tokens(&unrelated).unwrap();
        assert!(
            resolve_caller(&first, &credential).is_some(),
            "another appliance revoked this fixture's valid local browser session"
        );
    }

    /// Review of CTRL-09: on a member that is already paired, the peer
    /// credential could POST a different pairing and rewrite its addresses,
    /// listeners, secret and peer identity. A repeat of the applied pairing
    /// is still answered as applied; a different one needs the machine token.
    #[tokio::test]
    async fn the_peer_credential_cannot_re_pair_a_paired_member() {
        let path = seed("paired-member");
        let mut configured = Arc::try_unwrap(state(path.clone())).ok().unwrap();
        configured.tls_pin = Some("test-pin".into());
        let app = router(Arc::new(configured));
        let desired = crate::ha::paired_fixture();
        let secret = desired.system.config_sync.secret.clone().unwrap();
        let pair = |token: &str, expected: String, a: &Appliance| {
            Request::builder()
                .method("POST")
                .uri("/api/v1/ha/pair")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_string(&PairRequest {
                        expected_revision: expected,
                        appliance: a.clone(),
                    })
                    .unwrap(),
                ))
                .unwrap()
        };
        // First enrollment, as a pairing client does it: the expected revision
        // is the one the enrollment view carried.
        let viewed =
            crate::ha::revision(&enrollment_view(Appliance::load(&path).unwrap())).unwrap();
        let resp = app
            .clone()
            .oneshot(pair(TOKEN, viewed, &desired))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{}", body_string(resp).await);
        let paired = Appliance::load(&path).unwrap();
        let current = crate::ha::revision(&paired).unwrap();
        // A repeat is idempotent for the peer credential too.
        let resp = app
            .clone()
            .oneshot(pair(&secret, current.clone(), &desired))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{}", body_string(resp).await);
        // A different document is refused to it and changes nothing.
        let mut hostile = desired.clone();
        hostile.system.hostname = "taken-over".into();
        let resp = app.oneshot(pair(&secret, current, &hostile)).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "{}",
            body_string(resp).await
        );
        assert_eq!(
            Appliance::load(&path).unwrap().system.hostname,
            paired.system.hostname
        );
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    /// CTRL-06: `ha_pair` took the configuration's transaction lock and ran
    /// the live apply on the async worker itself. While another transaction
    /// held the lock, every such request parked a worker; on a two-core box
    /// two of them wedged the whole API, sign-in included. On a one-thread
    /// runtime the symptom is direct: nothing else runs until the lock is free.
    #[tokio::test(flavor = "current_thread")]
    async fn a_pairing_waiting_for_the_transaction_lock_does_not_hold_the_runtime() {
        let path = seed("unpaired-blocking");
        let mut configured = Arc::try_unwrap(state(path.clone())).ok().unwrap();
        configured.tls_pin = Some("test-pin".into());
        let app = router(Arc::new(configured));
        let expected = crate::ha::revision(&Appliance::load(&path).unwrap()).unwrap();
        let request = Request::builder()
            .method("POST")
            .uri("/api/v1/ha/pair")
            .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::to_string(&PairRequest {
                    expected_revision: expected,
                    appliance: crate::ha::paired_fixture(),
                })
                .unwrap(),
            ))
            .unwrap();
        let lock_path = path.with_extension("transaction.lock");
        let (held, release) = (
            std::sync::Arc::new(std::sync::Barrier::new(2)),
            std::time::Duration::from_millis(1500),
        );
        let holder = {
            let held = held.clone();
            std::thread::spawn(move || {
                let _lock = system::lock_config_at(&lock_path).unwrap();
                held.wait();
                std::thread::sleep(release);
            })
        };
        held.wait();
        let pairing = tokio::spawn(app.oneshot(request));
        let started = std::time::Instant::now();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let waited = started.elapsed();
        holder.join().unwrap();
        let _ = pairing.await;
        assert!(
            waited < std::time::Duration::from_millis(1000),
            "a 50 ms timer took {waited:?}: the pairing blocked the runtime on the lock"
        );
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    /// CTRL-09: a pairing used to replace the member's whole configuration,
    /// its accounts included. The member keeps who manages it, and a retried
    /// pairing whose acknowledgement was lost is still recognised as applied.
    #[tokio::test]
    async fn a_pairing_cannot_change_who_manages_the_member() {
        let path = seed("unpaired-fence");
        let mut configured = Arc::try_unwrap(state(path.clone())).ok().unwrap();
        configured.tls_pin = Some("test-pin".into());
        let app = router(Arc::new(configured));
        let expected = crate::ha::revision(&Appliance::load(&path).unwrap()).unwrap();
        let mut desired = crate::ha::paired_fixture();
        desired.system.logins = Appliance::from_toml(
            "[system]\nhostname = \"x\"\n[[system.login]]\nusername = \"mallory\"\n",
        )
        .unwrap()
        .system
        .logins;
        let request = || {
            Request::builder()
                .method("POST")
                .uri("/api/v1/ha/pair")
                .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_string(&PairRequest {
                        expected_revision: expected.clone(),
                        appliance: desired.clone(),
                    })
                    .unwrap(),
                ))
                .unwrap()
        };
        let resp = app.clone().oneshot(request()).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{}", body_string(resp).await);
        let saved = Appliance::load(&path).unwrap();
        assert!(
            saved.system.ha.is_some(),
            "the pairing itself did not apply"
        );
        assert!(
            saved.system.logins.is_empty(),
            "a pairing added an account to the member"
        );
        let retry = app.oneshot(request()).await.unwrap();
        assert_eq!(
            retry.status(),
            StatusCode::OK,
            "lost-ack retry must stay idempotent"
        );
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[tokio::test]
    async fn enrollment_requires_tls_machine_credential_and_revision_match() {
        let path = seed("unpaired");
        let app = router(state(path.clone()));
        assert_eq!(
            app.oneshot(get("/api/v1/ha/enrollment", Some(TOKEN)))
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        let mut configured = Arc::try_unwrap(state(path.clone())).ok().unwrap();
        configured.tls_pin = Some("test-pin".into());
        let state = Arc::new(configured);
        let app = router(state.clone());
        let response = app
            .clone()
            .oneshot(get("/api/v1/ha/enrollment", Some(TOKEN)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let current = Appliance::load(&path).unwrap();
        let desired = crate::ha::paired_fixture();
        let request = |expected: String, a: &Appliance| {
            Request::builder()
                .method("POST")
                .uri("/api/v1/ha/pair")
                .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_string(&PairRequest {
                        expected_revision: expected,
                        appliance: a.clone(),
                    })
                    .unwrap(),
                ))
                .unwrap()
        };
        assert_eq!(
            app.clone()
                .oneshot(request("stale".into(), &desired))
                .await
                .unwrap()
                .status(),
            StatusCode::CONFLICT
        );
        assert_eq!(Appliance::load(&path).unwrap().system.hostname, "unpaired");
        let expected = crate::ha::revision(&current).unwrap();
        assert_eq!(
            app.clone()
                .oneshot(request(expected.clone(), &desired))
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            app.clone()
                .oneshot(request(expected, &desired))
                .await
                .unwrap()
                .status(),
            StatusCode::OK,
            "lost-ack retry must be idempotent"
        );
        let proof = app
            .oneshot(get(&format!("/api/v1/ha/proof/{}", "a".repeat(64)), None))
            .await
            .unwrap();
        assert_eq!(proof.status(), StatusCode::OK);
        let proof: Value =
            serde_json::from_slice(&to_bytes(proof.into_body(), 8192).await.unwrap()).unwrap();
        // Keyed by the configured config-sync secret — the credential the
        // pairing peer presents next — not by the full-access machine token.
        let secret = Appliance::load(&path)
            .unwrap()
            .system
            .config_sync
            .secret
            .unwrap();
        assert_eq!(
            proof["proof"],
            crate::ha::enrollment_proof(&secret, &"a".repeat(64), "test-pin").unwrap()
        );
        assert_ne!(
            proof["proof"],
            crate::ha::enrollment_proof(TOKEN, &"a".repeat(64), "test-pin").unwrap()
        );
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
    /// CTRL-07: an earlier release wrote the config-sync secret into the
    /// machine token file and nothing ever took it out again — not removing
    /// the secret, not changing it. Provenance is recorded, not guessed from
    /// the token's shape: a token Sentinel minted is kept; a configured secret
    /// is replaced; so is one an archived configuration names (a secret since
    /// removed), whatever its length; anything else is adopted, so an
    /// operator's own token is not overwritten on every apply.
    #[test]
    fn a_machine_token_that_holds_a_config_sync_secret_is_retired() {
        use TokenDisposition::*;
        let minted = generate_machine_token().unwrap();
        let record = minted_digest(&minted);
        let never = || false;
        assert_eq!(
            machine_token_disposition(&minted, None, Some(&record), never),
            Keep
        );
        assert_eq!(
            machine_token_disposition(&minted, Some(PEER_SECRET), Some(&record), never),
            Keep
        );
        // The current secret, installed by an earlier release.
        assert_eq!(
            machine_token_disposition(PEER_SECRET, Some(PEER_SECRET), None, never),
            Replace
        );
        // Even recorded: a token that is the configured secret never stays.
        assert_eq!(
            machine_token_disposition(&minted, Some(&minted), Some(&record), never),
            Replace
        );
        // A removed secret of any shape — the minted 43-character one too —
        // is found in the archive and replaced.
        assert_eq!(
            machine_token_disposition(PEER_SECRET, None, None, || true),
            Replace
        );
        assert_eq!(
            machine_token_disposition(&minted, None, None, || true),
            Replace
        );
        // An unrecorded token nobody configured: an earlier release's mint, or
        // an operator's own. Kept, and recorded from now on.
        assert_eq!(
            machine_token_disposition("operator-chosen", None, None, never),
            Adopt
        );
        assert_eq!(
            machine_token_disposition(&minted, None, Some(&minted_digest("other")), never),
            Adopt
        );
        // The archive is consulted only when the record does not decide.
        assert_eq!(
            machine_token_disposition(&minted, None, Some(&record), || panic!("asked")),
            Keep
        );
    }

    #[test]
    fn machine_credential_rotation_is_immediate_and_fails_closed() {
        let path = seed("rotation");
        let token_path = path.with_file_name("machine-token");
        let mut configured = Arc::try_unwrap(state(path)).ok().unwrap();
        configured.token_path = Some(token_path.clone());
        assert!(resolve_caller(&configured, TOKEN).is_none());
        {
            use std::io::Write;
            let mut file = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&token_path)
                .unwrap();
            file.write_all(TOKEN.as_bytes()).unwrap();
        }
        assert!(resolve_caller(&configured, TOKEN).is_some());
        system::install_token(&token_path, "rotated-token").unwrap();
        assert!(resolve_caller(&configured, TOKEN).is_none());
        assert!(resolve_caller(&configured, "rotated-token").is_some());
        std::fs::remove_file(&token_path).unwrap();
        assert!(resolve_caller(&configured, "rotated-token").is_none());
        std::fs::remove_dir_all(token_path.parent().unwrap()).unwrap();
    }
    #[test]
    fn fleet_enrollment_tokens_are_redacted_from_every_read_shape() {
        let mut value = json!({"fleet":{"enrollment-token":"secret-fleet-enrollment","client-key":"/etc/fleet/client.key"}});
        redact_secrets(&mut value);
        assert_eq!(value["fleet"]["enrollment-token"], REDACTED);
        assert_eq!(value["fleet"]["client-key"], "/etc/fleet/client.key");
    }

    /// Each member registers with the fabric controller as itself: its own
    /// host id and certificate. A push from the other member keeps them.
    #[test]
    fn config_sync_preserves_receiver_fabric_identity() {
        let mut primary = crate::ha::paired_fixture();
        primary.protocols.bgp = Some(serde_json::from_value(json!({"local-as": 65001})).unwrap());
        primary.evpn.vtep_ip = Some("10.10.0.1".into());
        primary.evpn.underlay_interface = Some("wan0".into());
        let secondary_base = crate::ha::materialize_peer(primary.clone()).unwrap();
        let fabric = |host: &str| crate::config::Fabric {
            controller: vec!["https://192.0.2.10:50052".into()],
            host_id: host.into(),
            ca_certificate: "/var/lib/sentinel/fabric/ca.pem".into(),
            client_certificate: format!("/var/lib/sentinel/fabric/{host}.pem"),
            client_key: format!("/var/lib/sentinel/fabric/{host}.key"),
            ..Default::default()
        };
        let mut secondary = secondary_base.clone();
        secondary.fabric = Some(fabric("edge-b"));
        primary.fabric = Some(fabric("edge-a"));
        assert_eq!(
            merge_synced_config(primary.clone(), &secondary)
                .unwrap()
                .fabric,
            Some(fabric("edge-b"))
        );
        // A receiver without one is not given the sender's.
        assert_eq!(
            merge_synced_config(primary, &secondary_base)
                .unwrap()
                .fabric,
            None
        );
    }

    #[test]
    fn config_sync_preserves_receiver_fleet_identity() {
        let mut primary = crate::ha::paired_fixture();
        let mut secondary = crate::ha::materialize_peer(primary.clone()).unwrap();
        let fleet = crate::config::Fleet {
            controller_url: "https://fleet.example".into(),
            node_id: "secondary".into(),
            enrollment_token: "secondary-enrollment-credential".into(),
            ca_certificate: "/etc/fleet/ca.pem".into(),
            client_certificate: "/etc/fleet/client.pem".into(),
            client_key: "/etc/fleet/client.key".into(),
            signing_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            poll_interval: None,
            flow_telemetry: false,
        };
        secondary.fleet = Some(fleet.clone());
        let mut source = fleet.clone();
        source.node_id = "primary".into();
        source.enrollment_token = "primary-enrollment-credential".into();
        primary.fleet = Some(source);
        assert_eq!(
            merge_synced_config(primary, &secondary).unwrap().fleet,
            Some(fleet)
        );
    }

    #[test]
    fn paired_config_sync_swaps_profiles_and_rejects_wrong_cluster() {
        let mut primary = crate::ha::paired_fixture();
        let secondary = crate::ha::materialize_peer(primary.clone()).unwrap();
        primary.interfaces[0].mtu = Some(1400);
        let merged = merge_synced_config(primary.clone(), &secondary).unwrap();
        assert_eq!(merged.system.ha.unwrap().node(), 2);
        assert_eq!(
            merged.interfaces[0].address.as_deref(),
            Some("10.10.0.2/24")
        );
        assert_eq!(merged.interfaces[0].mtu, Some(1400));
        primary.system.ha.as_mut().unwrap().enabled = false;
        assert!(
            !merge_synced_config(primary.clone(), &secondary)
                .unwrap()
                .system
                .ha
                .unwrap()
                .enabled
        );
        primary.system.ha.as_mut().unwrap().cluster = "different-cluster-12345".into();
        assert!(merge_synced_config(primary, &secondary).is_err());
    }

    #[test]
    fn paired_sync_retains_predeclared_peer_interface_facts_on_reverse_policy_push() {
        use crate::config::{HaInterfaceIdentity, HaInterfaceLinkIdentity};
        let mut primary = crate::ha::paired_fixture();
        let prepared = HaInterfaceIdentity {
            address: Some("203.0.113.2/24".into()),
            address6: Some("2001:db8:42::2/64".into()),
            local: None,
            link: Some(HaInterfaceLinkIdentity {
                hw_id: Some("02:00:00:00:42:02".into()),
                remote: None,
            }),
        };
        primary
            .system
            .ha
            .as_mut()
            .unwrap()
            .peer_identity
            .as_mut()
            .unwrap()
            .interfaces
            .insert("future0".into(), prepared.clone());
        primary.validate().unwrap();
        let mut secondary = crate::ha::materialize_peer(primary.clone()).unwrap();
        assert!(!secondary.interfaces.iter().any(|i| i.name == "future0"));
        // A legitimate policy change on B must not discard the address/MAC
        // predeclared on A for a future B link which B cannot capture yet.
        secondary.firewall.stateful = false;
        secondary.interfaces[0].address = Some("10.10.0.3/24".into());
        let returned = merge_synced_config(secondary.clone(), &primary).unwrap();
        assert!(!returned.firewall.stateful);
        let peer = returned
            .system
            .ha
            .as_ref()
            .unwrap()
            .peer_identity
            .as_ref()
            .unwrap();
        assert_eq!(
            serde_json::to_value(&peer.interfaces["future0"]).unwrap(),
            serde_json::to_value(&prepared).unwrap()
        );
        // Current declared facts still come from B, not A's older profile.
        assert_eq!(
            peer.interfaces["wan0"].address.as_deref(),
            Some("10.10.0.3/24")
        );
        assert_eq!(
            returned.interfaces[0].address.as_deref(),
            Some("10.10.0.1/24")
        );
        assert_eq!(
            crate::configsync::shared_revision(&returned).unwrap(),
            crate::configsync::shared_revision(&secondary).unwrap()
        );

        // The prepared identity is usable when the link is later declared.
        let mut future = returned.interfaces[0].clone();
        future.name = "future0".into();
        future.address = Some("203.0.113.1/24".into());
        let mut expanded = returned.clone();
        expanded.interfaces.push(future);
        expanded.validate().unwrap();
        let peer = crate::ha::materialize_peer(expanded).unwrap();
        let future = peer
            .interfaces
            .iter()
            .find(|i| i.name == "future0")
            .unwrap();
        assert_eq!(future.address.as_deref(), Some("203.0.113.2/24"));
        assert_eq!(future.hw_id.as_deref(), Some("02:00:00:00:42:02"));

        // An explicit local removal must not be resurrected by a later push.
        let mut removed = returned;
        removed
            .system
            .ha
            .as_mut()
            .unwrap()
            .peer_identity
            .as_mut()
            .unwrap()
            .interfaces
            .remove("future0");
        let next = merge_synced_config(secondary, &removed).unwrap();
        assert!(
            !next
                .system
                .ha
                .unwrap()
                .peer_identity
                .unwrap()
                .interfaces
                .contains_key("future0")
        );
    }

    #[test]
    fn config_sync_keeps_member_identity_and_converges_policy() {
        let source = Appliance::from_toml(
            r#"
[system]
hostname = "sentinel-a"

[system.config-sync]
peer = ["10.43.0.41"]
secret = "unit-test-shared-state-credential-32-bytes"

[[interface]]
name = "wan"
address = "10.43.0.40/24"
zone = "wan"

[protocols]
router-id = "10.43.0.40"

[[protocols.vrrp]]
name = "cloud"
interface = "wan"
vrid = 42
priority = 200
virtual-address = ["10.43.0.254"]

[firewall]
stateful = false
"#,
        )
        .unwrap();
        let local = Appliance::from_toml(
            r#"
[system]
hostname = "sentinel-b"

[system.config-sync]
peer = ["10.43.0.40"]
secret = "unit-test-shared-state-credential-32-bytes"

[system.conntrack-sync]
listen = "10.43.0.41:5429"
peer = ["10.43.0.40:5429"]

[[interface]]
name = "wan"
address = "10.43.0.41/24"
zone = "wan"

[protocols]
router-id = "10.43.0.41"

[[protocols.vrrp]]
name = "cloud"
interface = "wan"
vrid = 42
priority = 100
virtual-address = ["10.43.0.253"]
"#,
        )
        .unwrap();

        let merged = merge_synced_config(source, &local).unwrap();
        assert_eq!(merged.system.hostname, "sentinel-b");
        assert_eq!(
            merged.interfaces[0].address.as_deref(),
            Some("10.43.0.41/24")
        );
        assert_eq!(merged.protocols.router_id.as_deref(), Some("10.43.0.41"));
        assert_eq!(merged.protocols.vrrp[0].priority, Some(100));
        assert_eq!(
            merged.protocols.vrrp[0].virtual_address,
            vec!["10.43.0.254"]
        );
        assert_eq!(merged.system.config_sync.peers, vec!["10.43.0.40"]);
        assert_eq!(
            merged.system.conntrack_sync.listen.as_deref(),
            Some("10.43.0.41:5429")
        );
        assert!(!merged.firewall.stateful);
    }

    /// The history endpoints answer the same question `show history` does, and
    /// in the same shape: a counter becomes a rate, a gauge stays a level, and
    /// a counter that was reset is a gap rather than the enormous spike that
    /// treating the wrap as a delta would draw.
    #[tokio::test]
    async fn the_history_endpoints_derive_rates_and_keep_gauges() {
        let root = std::env::temp_dir().join(format!("sentinel-hist-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        // SAFETY: a unit test, before any other thread reads the variable.
        unsafe { std::env::set_var("SENTINEL_METRICS_DIR", &root) };

        // A counter that climbs, then is reset.
        for (at, v) in [(1_000u64, 0u64), (1_060, 60_000), (1_120, 500)] {
            crate::metrics::record(&root, "iface.eth0.rx", at, v).unwrap();
        }
        crate::metrics::record(&root, "gauge.sessions", 1_000, 42).unwrap();
        crate::metrics::record(&root, "gauge.sessions", 1_060, 40).unwrap();

        let app = router(state(seed("fw")));
        let get = |path: String| {
            let app = app.clone();
            async move {
                let r = app
                    .oneshot(
                        Request::builder()
                            .uri(path)
                            .header("Authorization", format!("Bearer {TOKEN}"))
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let bytes = to_bytes(r.into_body(), usize::MAX).await.unwrap();
                serde_json::from_slice::<Value>(&bytes).unwrap()
            }
        };

        let listing = get("/api/v1/metrics".into()).await;
        let names: Vec<&str> = listing["series"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(names.contains(&"iface.eth0.rx"), "got {names:?}");

        let rx = get("/api/v1/metrics/minute/iface.eth0.rx".into()).await;
        let points = rx["points"].as_array().unwrap();
        assert_eq!(points.len(), 2, "three samples make two intervals");
        assert_eq!(
            points[0]["value"].as_f64().unwrap(),
            1000.0,
            "60000 B over 60 s"
        );
        assert!(
            points[1]["value"].is_null(),
            "the counter reset must be a gap, got {:?}",
            points[1]["value"]
        );

        // A gauge is a level: it must come back as it was stored, not as the
        // change in it.
        let g = get("/api/v1/metrics/minute/gauge.sessions".into()).await;
        let gp = g["points"].as_array().unwrap();
        assert_eq!(gp.len(), 2, "a gauge keeps every sample");
        assert_eq!(gp[0]["value"].as_u64().unwrap(), 42);
        assert_eq!(gp[1]["value"].as_u64().unwrap(), 40);

        let bad = get("/api/v1/metrics/nonsense/iface.eth0.rx".into()).await;
        assert!(bad["error"].is_string(), "an unknown resolution is refused");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The Prometheus scrape target lives behind the same bearer auth as the rest
    /// and answers in the text exposition format. Interface counters come from the
    /// host's own `/proc/net/dev`, so this asserts the transport (auth, status,
    /// content type, well-formedness) rather than a fixed series.
    #[tokio::test]
    async fn the_prometheus_endpoint_is_authed_and_well_formed() {
        let st = state(seed("fw"));

        // No token: refused, exactly like every other protected endpoint.
        let unauth = router(st.clone())
            .oneshot(get("/metrics", None))
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // With a token: 200, Prometheus content type, and — since the test host
        // has interfaces in /proc/net/dev — at least one counter family, each
        // sample line naming its metric with a labelled value.
        let resp = router(st)
            .oneshot(get("/metrics", Some(TOKEN)))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let ct = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        assert!(ct.starts_with("text/plain"), "content type was {ct:?}");
        let body = body_string(resp).await;
        // Every HELP line is matched by a TYPE line for the same family, and no
        // sample line is orphaned without its header.
        for line in body.lines() {
            if let Some(rest) = line.strip_prefix("# TYPE ") {
                assert!(
                    rest.ends_with(" counter") || rest.ends_with(" gauge"),
                    "unexpected metric type line {line:?}"
                );
            }
        }
        if body.contains("sentinel_interface_receive_bytes_total") {
            assert!(
                body.contains("# TYPE sentinel_interface_receive_bytes_total counter"),
                "a sample without its TYPE header: {body}"
            );
        }
    }

    #[tokio::test]
    async fn login_bounds_and_account_budget_are_enforced_before_password_work() {
        let app = router(state(seed("login-boundary")));
        let username = "audit-budget-user";
        let unknown = crate::api_throttle::UNKNOWN_SOURCE;
        let tables = crate::api_throttle::tables();
        for _ in 0..crate::api_throttle::SIGN_IN_PER_ACCOUNT_ORIGIN.max {
            tables.sign_in.begin(username, unknown).unwrap();
        }
        for (name, password, code, expected) in [
            (
                username.to_string(),
                "wrong".to_string(),
                String::new(),
                StatusCode::TOO_MANY_REQUESTS,
            ),
            (
                "x".repeat(4096),
                "wrong".to_string(),
                String::new(),
                StatusCode::BAD_REQUEST,
            ),
            (
                "valid-name".to_string(),
                "x".repeat(4097),
                String::new(),
                StatusCode::BAD_REQUEST,
            ),
            (
                "valid-name".to_string(),
                "wrong".to_string(),
                "0".repeat(65),
                StatusCode::BAD_REQUEST,
            ),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/v1/login")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({"username":name,"password":password,"code":code}).to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), expected);
        }
    }

    /// The handler reads `ConnectInfo` and refuses a locked address up front — the
    /// point being that the refusal comes *before* the password hash, so a locked
    /// guesser cannot make the box spend that work. Proven by pre-loading the
    /// limiter for an address, then driving one login from it and seeing 429.
    #[tokio::test]
    async fn a_locked_address_is_refused_with_429() {
        let ip: std::net::IpAddr = "203.0.113.8".parse().unwrap();
        let sources = &crate::api_throttle::tables().sign_in_sources;
        sources.forget(&ip);
        for _ in 0..crate::api_throttle::SIGN_IN_PER_SOURCE.max {
            sources.count(&ip).unwrap();
        }

        let mut req = Request::builder()
            .method("POST")
            .uri("/api/v1/login")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"username":"admin","password":"whatever"}"#))
            .unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([203, 0, 113, 8], 5555))));

        let resp = router(state(seed("fw"))).oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::TOO_MANY_REQUESTS,
            "a locked address must be refused before anything else"
        );
        assert!(resp.headers().contains_key(header::RETRY_AFTER));
        sources.forget(&ip);
    }

    /// With no `ConnectInfo` at all — an in-process oneshot, a peer-less transport
    /// — the per-IP limiter is simply skipped and the login proceeds on the
    /// per-account throttle alone. It must not error for want of an address.
    #[tokio::test]
    async fn a_login_without_connect_info_still_works() {
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/login")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"username":"","password":""}"#))
            .unwrap();
        let resp = router(state(seed("fw"))).oneshot(req).await.unwrap();
        // An empty username/password is a bad request, NOT a 500 and NOT a 429:
        // the missing ConnectInfo was tolerated and the handler ran normally.
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    /// A second factor is checked *after* the password and never instead of it,
    /// so an account with a code is not a way to get in without one — and a
    /// wrong code is the same refusal as a wrong password, which is what stops
    /// somebody probing which half they got right.
    #[test]
    fn an_account_with_a_second_factor_needs_both() {
        // The RFC 6238 secret, so the expected code is computable here rather
        // than being whatever the implementation happens to produce.
        const SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let hash = crate::passwd::hash("a-good-password").expect("hashing works here");
        let path = temp_config();
        let a = Appliance::from_toml(&format!(
            "[system]\nhostname = \"fw\"\n\
             [[system.group]]\nname = \"ops\"\npermission = \"read-write\"\n\
             [[system.login]]\nusername = \"vera\"\n\
             hashed-password = \"{hash}\"\ntotp = \"{SECRET}\"\ngroup = \"ops\"\n"
        ))
        .expect("the configuration parses");
        session::persist_appliance(&a, &path, false).unwrap();
        let st = state(path);

        // The right password with no code is refused — exactly as a wrong
        // password is, so the refusal does not confirm the password.
        let err = sign_in(&st, "vera", "a-good-password", "").expect_err("no code");
        let wrong = sign_in(&st, "vera", "not-the-password", "").expect_err("wrong");
        assert_eq!((err.status, err.message), (wrong.status, wrong.message));

        // A wrong code is refused the same way a wrong password is.
        assert!(sign_in(&st, "vera", "a-good-password", "000001").is_err());

        // The right code lets them in…
        let now = crate::aaa::unix_now();
        let code = crate::aaa::totp_at(SECRET, now).expect("the secret decodes");
        let session = sign_in(&st, "vera", "a-good-password", &code)
            .unwrap_or_else(|e| panic!("both factors were refused: {e:?}"));
        assert_eq!(session["user"], "vera");
        assert_eq!(session["permission"], "read-write");

        // A consumed code cannot mint a second session, including after an
        // API reconstruction and its ordinary expired-session sweep.
        let replay = sign_in(&st, "vera", "a-good-password", &code).unwrap_err();
        assert_eq!(replay.status, StatusCode::UNAUTHORIZED);
        sync_user_tokens(&st).unwrap();
        let reopened = state(st.config_path.clone());
        assert_eq!(
            sign_in(&reopened, "vera", "a-good-password", &code)
                .unwrap_err()
                .status,
            StatusCode::UNAUTHORIZED
        );

        // …and the code alone does not, because the password is still checked.
        assert!(sign_in(&st, "vera", "wrong", &code).is_err());
    }

    #[test]
    fn builtin_admin_without_a_group_can_sign_in_and_an_explicit_group_demotes_it() {
        let path = temp_config();
        let hash = crate::passwd::hash("bootstrap-admin-password").unwrap();
        let base = format!(
            "[system]\nhostname='bootstrap-admin-test'\n\
            [[system.group]]\nname='viewers'\npermission='read-only'\n\
            [[system.login]]\nusername='admin'\nhashed-password='{hash}'\n"
        );
        std::fs::write(&path, &base).unwrap();
        let st = state(path);
        let signed = sign_in(&st, "admin", "bootstrap-admin-password", "").unwrap();
        let token = signed["token"].as_str().unwrap();
        assert_eq!(signed["permission"], "read-write");
        assert!(resolve_caller(&st, token).unwrap().permission.may_write());
        std::fs::write(&st.config_path, format!("{base}group='viewers'\n")).unwrap();
        assert!(resolve_caller(&st, token).is_none());
        let viewer = sign_in(&st, "admin", "bootstrap-admin-password", "").unwrap();
        assert_eq!(viewer["permission"], "read-only");
        std::fs::write(
            &st.config_path,
            "[system]\nhostname='bootstrap-admin-test'\n",
        )
        .unwrap();
        assert!(resolve_caller(&st, viewer["token"].as_str().unwrap()).is_none());
    }

    /// The machine token is full access and has no account behind it — it is
    /// what a peer firewall presents when config-sync pushes a commit, and what
    /// an operator has before any account exists.
    #[test]
    fn the_machine_token_is_full_access_and_nameless() {
        let dir = tempdir();
        let cfg = dir.join("appliance.toml");
        std::fs::write(&cfg, "[system]\nhostname = \"fw\"\n").unwrap();
        let st = state(cfg);
        let caller = resolve_caller(&st, TOKEN).expect("the machine token was refused");
        assert_eq!(caller.user, None);
        assert!(caller.permission.may_write());
        // …and anything else is nobody.
        assert!(resolve_caller(&st, "not-the-token").is_none());
    }

    /// A session is only the secret; the **configuration** is the authority.
    /// An account whose group was taken away therefore grants nothing, even
    /// though its session is still on disk.
    #[test]
    fn a_withdrawn_group_withdraws_access() {
        let dir = tempdir();
        let cfg = dir.join("appliance.toml");
        let hash = crate::passwd::hash("alice-password").unwrap();
        let st = ApiState {
            telemetry: Arc::default(),
            updates: Arc::default(),
            token: TOKEN.to_string(),
            token_path: None,
            tls_pin: None,
            config_path: cfg.clone(),
            apply: Apply::off(),
            tokens_dir: dir.join("tokens"),
            directory: Arc::new(ConfiguredServers),
        };

        // With the group: read-only, and named.
        let account =
            format!("[[system.login]]\nusername = \"alice\"\nhashed-password = \"{hash}\"\n");
        std::fs::write(
            &cfg,
            format!(
                "[system]\nhostname = \"fw\"\n\
                 [[system.group]]\nname = \"viewers\"\npermission = \"read-only\"\n\
                 {account}group = \"viewers\"\n"
            ),
        )
        .unwrap();
        let session = sign_in(&st, "alice", "alice-password", "").expect("alice was refused");
        let token = session["token"].as_str().unwrap();
        let caller = resolve_caller(&st, token).expect("alice's session was refused");
        assert_eq!(caller.user.as_deref(), Some("alice"));
        assert!(!caller.permission.may_write());

        // Group removed from the account: the same token now resolves to nobody.
        std::fs::write(
            &cfg,
            format!(
                "[system]\nhostname = \"fw\"\n\
                 [[system.group]]\nname = \"viewers\"\npermission = \"read-only\"\n\
                 {account}"
            ),
        )
        .unwrap();
        assert!(resolve_caller(&st, token).is_none());
    }

    /// A scratch directory of this test's own, since these write real files.
    fn tempdir() -> PathBuf {
        let base = std::env::temp_dir().join(format!(
            "sentinel-rbac-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        ));
        std::fs::create_dir_all(&base).unwrap();
        base
    }
    static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    async fn body_string(resp: Response) -> String {
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    fn get(uri: &str, token: Option<&str>) -> Request<Body> {
        let mut b = Request::builder().method("GET").uri(uri);
        if let Some(t) = token {
            b = b.header(header::AUTHORIZATION, format!("Bearer {t}"));
        }
        b.body(Body::empty()).unwrap()
    }

    fn put(uri: &str, token: &str, json: &str) -> Request<Body> {
        Request::builder()
            .method("PUT")
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json.to_string()))
            .unwrap()
    }

    fn post_json(uri: &str, value: Value) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(value.to_string()))
            .unwrap()
    }

    fn advisory_candidate() -> Appliance {
        Appliance::from_toml(
            r#"
[system]
hostname="advisory-test"
[[interface]]
name="lan0"
zone="lan"
address="198.18.120.11/24"
[[interface]]
name="wan0"
zone="wan"
address="198.18.110.11/24"
[[rule]]
name="telnet"
from="lan"
to="wan"
proto="tcp"
port=23
action="reject"
"#,
        )
        .unwrap()
    }

    // Stored legacy policies remain readable and editable in unrelated fields;
    // these fixtures intentionally model an upgrade, not a new unsafe policy.
    fn seed_legacy_advisory() -> PathBuf {
        let path = temp_config();
        let mut baseline = advisory_candidate();
        baseline.system.hostname = "working".into();
        std::fs::write(&path, baseline.to_toml().unwrap()).unwrap();
        path
    }

    #[tokio::test]
    async fn destination_zone_admission_refuses_all_management_entry_points_before_save() {
        let path = seed("working");
        let original = std::fs::read(&path).unwrap();
        let candidate = advisory_candidate();
        let revision = crate::ha::revision(&Appliance::load(&path).unwrap()).unwrap();
        let script = session::flatten_config(&session::render_appliance(&candidate)).join("\n");
        let mut configured = Arc::try_unwrap(state(path.clone())).ok().unwrap();
        configured.tls_pin = Some("test-pin".into());
        let app = router(Arc::new(configured));
        for (method, uri, body) in [
            ("PUT", "/api/v1/config", serde_json::to_string(&candidate).unwrap()),
            ("POST", "/api/v1/configure", script.clone()),
            ("POST", "/api/v1/configure", format!("{script}\ncommit\nsave\n")),
            ("POST", "/api/v1/config/document", json!({"toml":candidate.to_toml().unwrap(),"expected_revision":revision,"validate_only":true}).to_string()),
            ("POST", "/api/v1/config/document", json!({"toml":candidate.to_toml().unwrap(),"expected_revision":revision,"validate_only":false}).to_string()),
            ("POST", "/api/v1/ha/pair", serde_json::to_string(&PairRequest {expected_revision: revision.clone(), appliance: candidate.clone()}).unwrap()),
        ] {
            let response = app.clone().oneshot(request_as(method, uri, TOKEN, body)).await.unwrap();
            let status = response.status();
            let body = body_string(response).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: {body}");
            assert!(body.contains("telnet"), "{uri}: {body}");
            assert_eq!(std::fs::read(&path).unwrap(), original, "{uri}");
            assert!(crate::safe_apply::status(&path).unwrap()["pending"].is_null(), "{uri}");
        }
    }

    #[tokio::test]
    async fn destination_zone_sync_refusal_does_not_consume_initial_authorization() {
        let (safe, local) = legacy_pair();
        let mut unsafe_policy = safe.clone();
        let mut rule = advisory_candidate().rules.remove(0);
        rule.from = "wan".into();
        unsafe_policy.rules.push(rule);
        unsafe_policy.validate().unwrap();
        let st = sync_state(&local);
        let original = std::fs::read(&st.config_path).unwrap();
        let app = router(st.clone());
        let response = app
            .clone()
            .oneshot(push(None, TOKEN, &unsafe_policy))
            .await
            .unwrap();
        let status = response.status();
        let body = body_string(response).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(body.contains("telnet"), "{body}");
        assert!(!synchronized_marker(&st).exists());
        assert_eq!(std::fs::read(&st.config_path).unwrap(), original);
        let response = app.oneshot(push(None, TOKEN, &safe)).await.unwrap();
        let status = response.status();
        assert_eq!(status, StatusCode::OK, "{}", body_string(response).await);
        assert!(synchronized_marker(&st).exists());
    }

    #[tokio::test]
    async fn api_advisory_configure_review_and_commit_include_existing_warnings() {
        for commit in [false, true] {
            let path = seed_legacy_advisory();
            let before = std::fs::read(&path).unwrap();
            let candidate = advisory_candidate();
            let expected = candidate.warnings();
            assert_eq!(expected.len(), 1);
            let mut script =
                session::flatten_config(&session::render_appliance(&candidate)).join("\n");
            if commit {
                script.push_str("\ncommit\nsave\n");
            }
            let response = router(state(path.clone()))
                .oneshot(request_as("POST", "/api/v1/configure", TOKEN, script))
                .await
                .unwrap();
            let status = response.status();
            let body: Value = serde_json::from_str(&body_string(response).await).unwrap();
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body["warnings"], json!(expected));
            assert_eq!(body["ok"], true);
            let output = body["output"].as_str().unwrap();
            for warning in &expected {
                assert!(
                    output
                        .lines()
                        .any(|line| line == format!("warning: {warning}"))
                );
            }
            if commit {
                assert!(output.starts_with("commit ok; configuration applied and saved"));
                assert_eq!(
                    Appliance::load(&path).unwrap().to_toml().unwrap(),
                    candidate.to_toml().unwrap()
                );
            } else {
                assert!(output.starts_with("validation ok; nothing applied"));
                assert_eq!(std::fs::read(&path).unwrap(), before);
            }
            assert!(crate::safe_apply::status(&path).unwrap()["pending"].is_null());
        }
    }

    #[tokio::test]
    async fn api_advisory_whole_config_put_reports_warnings_without_refusing() {
        let path = seed_legacy_advisory();
        let candidate = advisory_candidate();
        let response = router(state(path.clone()))
            .oneshot(put(
                "/api/v1/config",
                TOKEN,
                &serde_json::to_string(&candidate).unwrap(),
            ))
            .await
            .unwrap();
        let status = response.status();
        let body: Value = serde_json::from_str(&body_string(response).await).unwrap();
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["warnings"], json!(candidate.warnings()));
        assert_eq!(body["saved"], true);
        assert_eq!(body["applied"], false);
        assert_eq!(
            Appliance::load(&path).unwrap().to_toml().unwrap(),
            candidate.to_toml().unwrap()
        );
    }

    #[tokio::test]
    async fn api_advisory_document_review_and_provisional_apply_retain_cas_and_revert() {
        let path = seed_legacy_advisory();
        let before = std::fs::read(&path).unwrap();
        let app = router(state(path.clone()));
        let candidate = advisory_candidate();
        let revision = crate::ha::revision(&Appliance::load(&path).unwrap()).unwrap();
        let request = json!({
            "toml":candidate.to_toml().unwrap(),
            "expected_revision":revision,
            "validate_only":true,
        });
        let response = app
            .clone()
            .oneshot(post_json("/api/v1/config/document", request.clone()))
            .await
            .unwrap();
        let status = response.status();
        let body: Value = serde_json::from_str(&body_string(response).await).unwrap();
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["warnings"], json!(candidate.warnings()));
        assert_eq!(body["valid"], true);
        assert!(body["diff"].as_str().unwrap().contains("advisory-test"));
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(crate::safe_apply::status(&path).unwrap()["pending"].is_null());

        let mut admission = request.clone();
        admission["validate_only"] = json!(false);
        let response = app
            .clone()
            .oneshot(post_json("/api/v1/config/document", admission.clone()))
            .await
            .unwrap();
        let status = response.status();
        let admitted: Value = serde_json::from_str(&body_string(response).await).unwrap();
        assert_eq!(status, StatusCode::OK, "{admitted}");
        assert_eq!(admitted["warnings"], json!(candidate.warnings()));
        assert!(admitted["pending"]["id"].is_string());
        assert_eq!(
            Appliance::load(&path).unwrap().to_toml().unwrap(),
            candidate.to_toml().unwrap()
        );

        let stale = app
            .clone()
            .oneshot(post_json("/api/v1/config/document", admission))
            .await
            .unwrap();
        assert_eq!(stale.status(), StatusCode::CONFLICT);
        let stale: Value = serde_json::from_str(&body_string(stale).await).unwrap();
        assert!(stale.get("warnings").is_none());
        let response = app
            .oneshot(post_json(
                "/api/v1/config/revert",
                json!({"id":admitted["pending"]["id"]}),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[tokio::test]
    async fn api_advisory_clean_config_has_an_empty_array_and_unchanged_output() {
        let path = seed("clean");
        let before = std::fs::read(&path).unwrap();
        let app = router(state(path.clone()));
        for (script, output) in [
            ("", "validation ok; nothing applied"),
            (
                "commit\nsave\n",
                "commit ok; configuration applied and saved",
            ),
        ] {
            let response = app
                .clone()
                .oneshot(request_as(
                    "POST",
                    "/api/v1/configure",
                    TOKEN,
                    script.into(),
                ))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let body: Value = serde_json::from_str(&body_string(response).await).unwrap();
            assert_eq!(body["warnings"], json!([]));
            assert_eq!(body["output"], output);
            assert_eq!(body["ok"], true);
        }
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[tokio::test]
    async fn destination_zone_admission_redacts_secrets_in_refused_rule_names() {
        for secret in ["x", "admission-secret-\"quoted\\value-end"] {
            let path = seed("working");
            let original = std::fs::read(&path).unwrap();
            let mut candidate = advisory_candidate();
            candidate.system.config_sync.secret = Some(secret.into());
            candidate.rules[0].name = format!("label-{secret}");
            candidate.validate().unwrap();
            let response = router(state(path.clone()))
                .oneshot(put(
                    "/api/v1/config",
                    TOKEN,
                    &serde_json::to_string(&candidate).unwrap(),
                ))
                .await
                .unwrap();
            let status = response.status();
            let body: Value = serde_json::from_str(&body_string(response).await).unwrap();
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
            let error = body["error"].as_str().unwrap();
            assert!(
                error.contains("destination-zone admission refused"),
                "{error}"
            );
            assert!(error.contains(REDACTED), "{error}");
            // The fixed guidance can legitimately contain a short secret like
            // `x` (in "explicit"); only the echoed label is sensitive data.
            assert!(!error.contains(&format!("label-{secret}")), "{error}");
            let quoted = serde_json::to_string(&format!("label-{secret}")).unwrap();
            assert!(!error.contains(&quoted[1..quoted.len() - 1]), "{error}");
            if secret.len() > 1 {
                assert!(!error.contains(secret), "{error}");
                let escaped = serde_json::to_string(secret).unwrap();
                assert!(!error.contains(&escaped[1..escaped.len() - 1]), "{error}");
            }
            assert!(!error.chars().any(char::is_control), "{error:?}");
            assert!(error.contains("explicit destination"), "{error}");
            assert_eq!(std::fs::read(&path).unwrap(), original);
            assert!(crate::safe_apply::status(&path).unwrap()["pending"].is_null());
        }
    }

    #[tokio::test]
    async fn api_advisory_redacts_short_and_escaped_secrets_in_success_responses() {
        // A short secret in a field that may be short (the config-sync secret
        // no longer may), and an escaped one in the free-form config-sync
        // secret (which may hold quotes and backslashes, not control bytes).
        for secret in [
            "x",
            "advisory\"quoted\\9f2c7a1eb84d5f0e3c6a29b17d4e8f05a3c6b2d9e1f7a4c8",
        ] {
            let path = seed("working");
            let mut candidate = advisory_candidate();
            candidate.rules[0].action = crate::config::Action::Accept;
            if secret.len() == 1 {
                candidate.services.snmp.community = Some(secret.into());
            } else {
                candidate.system.config_sync.secret = Some(secret.into());
            }
            candidate.rules[0].name = format!("label-{secret}");
            candidate.validate().unwrap();
            let response = router(state(path))
                .oneshot(put(
                    "/api/v1/config",
                    TOKEN,
                    &serde_json::to_string(&candidate).unwrap(),
                ))
                .await
                .unwrap();
            let status = response.status();
            let body: Value = serde_json::from_str(&body_string(response).await).unwrap();
            assert_eq!(status, StatusCode::OK, "{body}");
            let warnings = body["warnings"].as_array().unwrap();
            assert_eq!(warnings.len(), 1);
            let warning = warnings[0].as_str().unwrap();
            let quoted = format!("{secret:?}");
            assert!(!warning.contains(secret));
            assert!(!warning.contains(&quoted[1..quoted.len() - 1]));
            assert!(warning.contains(REDACTED));
            assert!(!warning.chars().any(char::is_control));
        }
    }

    #[test]
    fn api_advisory_control_characters_cannot_inject_output_or_change_pending_identity() {
        let mut candidate = advisory_candidate();
        let zone = "wan\nerror: injected\r\t\u{1b}";
        candidate.interfaces[1].zone = Some(zone.into());
        candidate.rules[0].to = Some(zone.into());
        let warnings = configuration_advisories(&candidate);
        assert_eq!(warnings.len(), 1);
        assert!(!warnings[0].chars().any(char::is_control));
        assert!(warnings[0].contains("wan\\nerror: injected\\r\\t\\u{1b}"));
        let before = json!({
            "accepted":true,"applied":false,"saved":false,
            "pending":{"id":"unchanged-id","revision":"unchanged-revision","ready":false},
            "output":"commit ok; provisional application started; confirmation required",
        });
        let response = with_configuration_advisories(before.clone(), &warnings);
        for field in ["accepted", "applied", "saved", "pending"] {
            assert_eq!(response[field], before[field]);
        }
        let lines: Vec<_> = response["output"].as_str().unwrap().lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[1].starts_with("warning: "));
        assert!(!lines.iter().any(|line| line.starts_with("error:")));
    }

    #[tokio::test]
    async fn api_advisory_does_not_bypass_write_auth_or_refused_batches() {
        let path = seed("working");
        let mut previous = Appliance::load(&path).unwrap();
        let account = Appliance::from_toml(
            "[system]\nhostname='viewer'\n[[system.group]]\nname='viewers'\npermission='read-only'\n[[system.login]]\nusername='viewer'\ngroup='viewers'\n",
        ).unwrap();
        previous.system.groups = account.system.groups;
        previous.system.logins = account.system.logins;
        session::persist_appliance(&previous, &path, false).unwrap();
        let before = std::fs::read(&path).unwrap();
        let state = state(path.clone());
        let viewer = open_test_session(&state, "viewer");
        let app = router(state);
        let candidate = advisory_candidate();
        let revision = crate::ha::revision(&previous).unwrap();
        for (method, uri, body) in [
            ("PUT", "/api/v1/config", serde_json::to_string(&candidate).unwrap()),
            ("POST", "/api/v1/configure", "set rule telnet from lan\ncommit\n".into()),
            ("POST", "/api/v1/config/document", json!({"toml":candidate.to_toml().unwrap(),"expected_revision":revision,"validate_only":true}).to_string()),
        ] {
            let response = app
                .clone()
                .oneshot(request_as(method, uri, &viewer, body))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
            let body: Value = serde_json::from_str(&body_string(response).await).unwrap();
            assert!(body.get("warnings").is_none());
        }
        let response = app
            .oneshot(request_as(
                "POST",
                "/api/v1/configure",
                TOKEN,
                "set system hostname changed\nset nonsense invalid\ncommit\n".into(),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body: Value = serde_json::from_str(&body_string(response).await).unwrap();
        assert!(body.get("warnings").is_none());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(crate::safe_apply::status(&path).unwrap()["pending"].is_null());
    }

    #[tokio::test]
    async fn document_validation_cas_confirmation_and_revert_share_one_transaction() {
        let path = seed("working");
        let app = router(state(path.clone()));
        let response = app
            .clone()
            .oneshot(get("/api/v1/config/document", Some(TOKEN)))
            .await
            .unwrap();
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let document: Value = serde_json::from_str(&body_string(response).await).unwrap();
        let mut request = json!({"toml":"[system]\nhostname=\"provisional\"\n","expected_revision":document["revision"],"validate_only":true});
        let response = app
            .clone()
            .oneshot(post_json("/api/v1/config/document", request.clone()))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(body_string(response).await.contains("provisional"));
        assert_eq!(Appliance::load(&path).unwrap().system.hostname, "working");
        request["validate_only"] = json!(false);
        let response = app
            .clone()
            .oneshot(post_json("/api/v1/config/document", request.clone()))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let result: Value = serde_json::from_str(&body_string(response).await).unwrap();
        assert!(result["pending"]["remaining_seconds"].as_u64().unwrap() <= 60);
        let response = app
            .clone()
            .oneshot(post_json("/api/v1/config/confirm", json!({"id":"wrong"})))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let response = app
            .clone()
            .oneshot(post_json("/api/v1/config/document", request))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let response = app
            .clone()
            .oneshot(post_json(
                "/api/v1/config/revert",
                json!({"id":result["pending"]["id"]}),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(Appliance::load(&path).unwrap().system.hostname, "working");
        let mut request = document.clone();
        request["toml"] = json!("[system]\nhostname=\"confirmed\"\n");
        request.as_object_mut().unwrap().remove("revision");
        request["expected_revision"] = document["revision"].clone();
        let response = app
            .clone()
            .oneshot(post_json("/api/v1/config/document", request))
            .await
            .unwrap();
        let result: Value = serde_json::from_str(&body_string(response).await).unwrap();
        let response = app
            .oneshot(post_json(
                "/api/v1/config/confirm",
                json!({"id":result["pending"]["id"]}),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(!crate::safe_apply::recover(&path, &Apply::off(), true, false).unwrap());
        assert_eq!(Appliance::load(&path).unwrap().system.hostname, "confirmed");
    }

    #[tokio::test]
    async fn accepting_the_current_network_is_refused_while_recovery_can_still_succeed() {
        let path = seed("working");
        let app = router(state(path.clone()));
        let revision = crate::ha::revision(&Appliance::load(&path).unwrap()).unwrap();
        let response = app
            .clone()
            .oneshot(post_json(
                "/api/v1/config/document",
                json!({"toml":"[system]\nhostname=\"provisional\"\n","expected_revision":revision}),
            ))
            .await
            .unwrap();
        let result: Value = serde_json::from_str(&body_string(response).await).unwrap();
        let response = app
            .oneshot(post_json(
                "/api/v1/config/recovery/accept",
                json!({"id":result["pending"]["id"]}),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert!(body_string(response).await.contains("still in progress"));
        assert!(crate::safe_apply::status(&path).unwrap()["pending"].is_object());
        crate::safe_apply::recover(&path, &Apply::off(), true, false).unwrap();
    }

    #[tokio::test]
    async fn concurrent_documents_cannot_overwrite_the_same_baseline() {
        let path = seed("working");
        let app = router(state(path.clone()));
        let revision = crate::ha::revision(&Appliance::load(&path).unwrap()).unwrap();
        let request = |hostname: &str| {
            post_json(
                "/api/v1/config/document",
                json!({
                    "toml":format!("[system]\nhostname=\"{hostname}\"\n"),
                    "expected_revision":revision
                }),
            )
        };
        let (a, b) = tokio::join!(
            app.clone().oneshot(request("first")),
            app.oneshot(request("second"))
        );
        let mut statuses = [a.unwrap().status().as_u16(), b.unwrap().status().as_u16()];
        statuses.sort();
        assert_eq!(statuses, [200, 409]);
        assert!(crate::safe_apply::status(&path).unwrap()["pending"].is_object());
        crate::safe_apply::recover(&path, &Apply::off(), true, false).unwrap();
        assert_eq!(Appliance::load(&path).unwrap().system.hostname, "working");
    }

    #[tokio::test]
    async fn configure_is_atomic_and_does_not_execute_operational_commands() {
        let path = seed("working");
        let app = router(state(path.clone()));
        for script in [
            "set system hostname partial\nset nonsense nope\ncommit\nsave\n",
            "run confirm-rollback\n",
            "save /tmp/escape.toml\n",
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/v1/configure")
                        .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
                        .body(Body::from(script))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            assert_eq!(Appliance::load(&path).unwrap().system.hostname, "working");
        }
    }

    #[tokio::test]
    async fn configure_invalid_candidate_returns_400_without_saving_or_admission() {
        let path = seed("working");
        let before = std::fs::read(&path).unwrap();
        let app = router(state(path.clone()));
        for tail in ["", "commit\nsave\n"] {
            // Both setters are valid CLI paths, but the complete DNAT object
            // lacks its mandatory zone and port. Exercise candidate validation,
            // not the numbered per-line refusal branch.
            let script = format!(
                "set system hostname partial\nset nat destination incomplete to 10.0.0.5:80\n{tail}"
            );
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/v1/configure")
                        .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
                        .body(Body::from(script))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            let body = body_string(response).await;
            assert!(body.contains("nat destination"), "{body}");
            assert!(!body.contains("line 2 refused:"), "{body}");
            assert_eq!(std::fs::read(&path).unwrap(), before);
            assert!(crate::safe_apply::status(&path).unwrap()["pending"].is_null());
        }
    }

    #[tokio::test]
    async fn member_observations_require_auth_and_exact_configured_membership() {
        let app = router(state(seed("working")));
        for uri in [
            "/api/v1/telemetry/snapshot",
            "/api/v1/stack/127.0.0.1/telemetry",
            "/api/v1/stack/127.0.0.1/system/health",
        ] {
            assert_eq!(
                app.clone().oneshot(get(uri, None)).await.unwrap().status(),
                StatusCode::UNAUTHORIZED,
                "{uri}"
            );
        }
        for uri in [
            "/api/v1/stack/127.0.0.1/telemetry",
            "/api/v1/stack/127.0.0.1/system/health",
            "/api/v1/stack/%2e%2e/telemetry",
            "/api/v1/stack/127.0.0.1%2fother/system/health",
        ] {
            let response = app.clone().oneshot(get(uri, Some(TOKEN))).await.unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
            assert!(
                body_string(response)
                    .await
                    .contains("not a configured stack member")
            );
        }
    }

    #[test]
    fn observation_redaction_handles_escaped_json_secrets() {
        let secret = "quoted-credential-\"abc\\def".to_string();
        let mut value = json!({"errors":{"agent":format!("failed {secret}")},
            "events":[{"rule":secret}],"count":42,"ok":true});
        scrub_observation(&mut value, std::slice::from_ref(&secret));
        assert!(!value.to_string().contains("quoted-credential"));
        assert_eq!(value["count"], 42);
        assert_eq!(value["ok"], true);
        assert!(
            value["errors"]["agent"]
                .as_str()
                .unwrap()
                .contains("failed")
        );
    }

    #[tokio::test]
    async fn member_observations_use_real_pinned_https_and_contain_peer_auth_failures() {
        // Two real API routers, connected through TLS and curl, not an HTTP
        // adapter mock. Neither API may mutate the host's network.
        let remote_path = seed("remote-observation-test");
        let directory = remote_path.parent().unwrap();
        let cert = directory.join("cert.pem");
        let key = directory.join("key.pem");
        system::ensure_self_signed_cert(&cert, &key, "peer", &["127.0.0.1".into()]).unwrap();
        let pin = system::cert_pubkey_pin(&cert).unwrap();
        install_crypto_provider();
        let tls = axum_server::tls_rustls::RustlsConfig::from_pem_file(&cert, &key)
            .await
            .unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let remote = router(state(remote_path));
        let server = tokio::spawn(async move {
            axum_server::from_tcp_rustls(listener, tls)
                .serve(remote.into_make_service())
                .await
                .unwrap();
        });
        let local_path = seed("local-observation-test");
        let mut appliance = Appliance::load(&local_path).unwrap();
        appliance.system.config_sync.peers = vec![address.to_string()];
        appliance.system.config_sync.secret = Some(TOKEN.into());
        appliance.system.config_sync.peer_fingerprint = Some(pin);
        // Exercise the read-only account boundary as well as machine transport.
        let viewers = Appliance::from_toml("[system]\nhostname=\"viewer-test\"\n[[system.group]]\nname=\"viewers\"\npermission=\"read-only\"\n[[system.login]]\nusername=\"viewer\"\ngroup=\"viewers\"\n").unwrap();
        appliance.system.groups = viewers.system.groups;
        appliance.system.logins = viewers.system.logins;
        session::persist_appliance(&appliance, &local_path, false).unwrap();
        let local = state(local_path.clone());
        let session = open_test_session(&local, "viewer");
        let app = router(local);
        for suffix in ["telemetry", "system/health"] {
            let uri = format!("/api/v1/stack/{address}/{suffix}");
            let response = app
                .clone()
                .oneshot(get(&uri, Some(&session)))
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::OK,
                "{suffix}: {}",
                body_string(response).await
            );
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            let value: Value = serde_json::from_str(&body_string(response).await).unwrap();
            if suffix == "telemetry" {
                assert!(value["sequence"].as_u64().is_some());
                assert!(value["interfaces"].is_array());
                assert!(value["events"].is_array());
                assert!(value["errors"].is_object());
            } else {
                assert!(value["clock"].is_object());
                assert!(value["tpm"].is_object());
            }
        }
        // A mismatched pin is never retried without verification. Peer errors
        // must not impersonate expiration of the browser's valid local session.
        appliance.system.config_sync.peer_fingerprint =
            Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into());
        session::persist_appliance(&appliance, &local_path, false).unwrap();
        let uri = format!("/api/v1/stack/{address}/telemetry");
        let response = app.clone().oneshot(get(&uri, Some(TOKEN))).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert!(!body_string(response).await.contains(TOKEN));
        appliance.system.config_sync.peer_fingerprint =
            Some(system::cert_pubkey_pin(&cert).unwrap());
        appliance.system.config_sync.secret = Some("wrong-peer-credential-0123456789".into());
        session::persist_appliance(&appliance, &local_path, false).unwrap();
        let response = app.oneshot(get(&uri, Some(TOKEN))).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        server.abort();
    }

    #[tokio::test]
    async fn telemetry_is_authenticated_and_not_buffered_or_cached() {
        let app = router(state(seed("working")));
        assert_eq!(
            app.clone()
                .oneshot(get("/api/v1/telemetry", None))
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        let response = app
            .oneshot(get("/api/v1/telemetry", Some(TOKEN)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "text/event-stream"
        );
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(response.headers()["x-accel-buffering"], "no");
    }

    #[tokio::test]
    async fn read_only_accounts_cannot_read_full_toml_or_confirm_revisions() {
        let path = seed("working");
        let hash = crate::passwd::hash("a-good-password").unwrap();
        let appliance = Appliance::from_toml(&format!("[system]\nhostname=\"working\"\n[[system.group]]\nname=\"viewers\"\npermission=\"read-only\"\n[[system.login]]\nusername=\"viewer\"\nhashed-password=\"{hash}\"\ngroup=\"viewers\"\n")).unwrap();
        session::persist_appliance(&appliance, &path, false).unwrap();
        let mut configured = Arc::try_unwrap(state(path.clone())).ok().unwrap();
        configured.tokens_dir = path.parent().unwrap().join("tokens");
        let credential = sign_in(&configured, "viewer", "a-good-password", "").unwrap()["token"]
            .as_str()
            .unwrap()
            .to_string();
        let app = router(Arc::new(configured));
        assert_eq!(
            app.clone()
                .oneshot(get("/api/v1/config", Some(credential.trim())))
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            app.clone()
                .oneshot(get("/api/v1/config/document", Some(credential.trim())))
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        for endpoint in ["confirm", "revert", "document"] {
            let request = Request::builder()
                .method("POST")
                .uri(format!("/api/v1/config/{endpoint}"))
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {}", credential.trim()),
                )
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .unwrap();
            assert_eq!(
                app.clone().oneshot(request).await.unwrap().status(),
                StatusCode::FORBIDDEN
            );
        }
    }

    #[test]
    fn a_running_only_listener_uses_the_new_tls_settings_and_invalid_runtime_state_fails_closed() {
        let config = seed("working");
        let listener = config.with_extension("listener.json");
        assert!(web_settings(&config, None).unwrap().tls);
        let web = crate::config::WebConsole {
            tls: false,
            ..Default::default()
        };
        system::install_config_file(&listener, &serde_json::to_string(&web).unwrap()).unwrap();
        assert!(!web_settings(&config, Some(&listener)).unwrap().tls);
        assert!(
            Appliance::load(&config).unwrap().services.web.tls,
            "the saved baseline was changed to configure the listener"
        );
        std::fs::write(&listener, "broken").unwrap();
        assert!(web_settings(&config, Some(&listener)).is_err());
        std::fs::remove_file(&listener).unwrap();
        assert!(web_settings(&config, Some(&listener)).is_err());
    }

    #[tokio::test]
    async fn health_needs_no_auth() {
        let st = state(seed("seed-host"));
        let resp = router(st)
            .oneshot(get("/api/v1/health", None))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(body_string(resp).await.contains("ok"));
    }

    #[tokio::test]
    async fn system_health_requires_authentication_and_is_read_only() {
        let path = seed("diagnostic-host");
        let st = state(path.clone());
        let original = std::fs::read(&path).unwrap();
        let denied = router(st.clone())
            .oneshot(get("/api/v1/system/health", None))
            .await
            .unwrap();
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
        let response = router(st)
            .oneshot(get("/api/v1/system/health", Some(TOKEN)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let result: Value = serde_json::from_str(&body_string(response).await).unwrap();
        assert!(result["clock"].is_object());
        assert!(result["systemd"].is_object());
        assert!(result["tpm"].is_object());
        assert!(result["issues"].is_array());
        assert_eq!(std::fs::read(&path).unwrap(), original);
    }

    #[tokio::test]
    async fn read_only_account_can_observe_system_health() {
        let path = seed("diagnostic-viewer");
        let password = "health-test-password";
        let hash = crate::passwd::hash(password).unwrap();
        std::fs::write(
            &path,
            format!("[system]\nhostname=\"diagnostic-viewer\"\n[[system.group]]\nname=\"viewers\"\npermission=\"read-only\"\n[[system.login]]\nusername=\"viewer\"\nhashed-password=\"{hash}\"\ngroup=\"viewers\"\n"),
        ).unwrap();
        let original = std::fs::read(&path).unwrap();
        let mut st = state(path.clone());
        let tokens = path.parent().unwrap().join("health-tokens");
        Arc::get_mut(&mut st).unwrap().tokens_dir = tokens;
        let login = sign_in(&st, "viewer", password, "").unwrap();
        let credential = login["token"].as_str().unwrap();
        let response = router(st)
            .oneshot(get("/api/v1/system/health", Some(credential)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(std::fs::read(&path).unwrap(), original);
    }

    /// The document a client reads before it has a token, so it is open like
    /// `health` — and it is the router's own routes, or the check in
    /// `openapi.rs` would have failed first.
    #[tokio::test]
    async fn the_openapi_document_needs_no_auth_and_names_the_trace() {
        let st = state(seed("seed-host"));
        let resp = router(st)
            .oneshot(get("/api/v1/openapi.json", None))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_string(resp).await;
        let doc: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(doc["openapi"], "3.1.0");
        assert!(doc["paths"]["/api/v1/trace"]["get"].is_object());
    }

    /// The closed sets the console's pickers are filled from. Behind the token
    /// like everything else, an unknown kind is a 400 rather than an empty
    /// list — a picker that is quietly empty because the console asked for
    /// something that does not exist is the failure that looks like success.
    #[tokio::test]
    async fn choices_answer_with_a_list_and_refuse_a_kind_they_do_not_have() {
        let st = state(seed("seed-host"));
        let resp = router(st.clone())
            .oneshot(get("/api/v1/choices/timezone", Some(TOKEN)))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_string(resp).await;
        let parsed: Value = serde_json::from_str(&body).expect("json");
        assert!(parsed["options"].is_array(), "{body}");

        let resp = router(st.clone())
            .oneshot(get("/api/v1/choices/timezone", None))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        let resp = router(st)
            .oneshot(get("/api/v1/choices/nonsense", Some(TOKEN)))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn rejects_missing_token() {
        let st = state(seed("seed-host"));
        let resp = router(st)
            .oneshot(get("/api/v1/config", None))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn rejects_wrong_token() {
        let st = state(seed("seed-host"));
        let resp = router(st)
            .oneshot(get("/api/v1/config", Some("not-the-token")))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn get_config_roundtrips_the_model() {
        let st = state(seed("round-trip-host"));
        let resp = router(st)
            .oneshot(get("/api/v1/config", Some(TOKEN)))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        // The body is the real Appliance JSON; parse it back and check the model.
        let a = Appliance::from_json(&body_string(resp).await).unwrap();
        assert_eq!(a.system.hostname, "round-trip-host");
    }

    /// A read-only caller can reach `GET /config`, so the config it returns must
    /// carry no secret material: the config-sync bearer secret (which IS the
    /// machine's full-access API token), RADIUS secrets, login password hashes
    /// and TOTP secrets are all redacted before the config leaves the box.
    #[tokio::test]
    async fn get_config_redacts_every_secret() {
        let path = temp_config();
        let hash = crate::passwd::hash("a-good-password").expect("hashing works here");
        let toml = format!(
            "[system]\nhostname = \"fw\"\n\
             [system.config-sync]\npeer = [\"10.0.0.2\"]\nsecret = \"machine-token-s3cret\"\n\
             [[system.aaa.radius]]\nserver = \"10.0.0.9\"\nsecret = \"radius-shared-secret\"\n\
             [[system.aaa.tacacs]]\nserver = \"10.0.0.10\"\nsecret = \"tacacs-shared-secret\"\n\
             [[system.group]]\nname = \"ops\"\npermission = \"read-write\"\n\
             [[system.login]]\nusername = \"vera\"\n\
             hashed-password = \"{hash}\"\ntotp = \"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\"\ngroup = \"ops\"\n"
        );
        let a = Appliance::from_toml(&toml).expect("the configuration parses");
        session::persist_appliance(&a, &path, false).unwrap();
        let st = state(path);

        let resp = router(st)
            .oneshot(get("/api/v1/config", Some(TOKEN)))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_string(resp).await;

        // Not one byte of any secret survives the read path…
        for leaked in [
            "machine-token-s3cret",
            "radius-shared-secret",
            "tacacs-shared-secret",
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
            hash.as_str(),
        ] {
            assert!(
                !body.contains(leaked),
                "GET /config leaked a secret ({leaked:?}): {body}"
            );
        }
        // …and the redaction marker is there in their place, so the reader can
        // still tell that a secret is set.
        assert!(
            body.contains(REDACTED),
            "secrets should be replaced by the redaction marker: {body}"
        );
        // Non-secret structure is untouched.
        let parsed: Value = serde_json::from_str(&body).expect("json");
        assert_eq!(parsed["system"]["hostname"], "fw");
    }

    /// The subscription key is an entitlement — whoever holds it can consume
    /// the subscription — so it must never leave over the API, in any channel,
    /// however the config was written. The redaction marker takes its place so
    /// a reader can still see that a key IS configured.
    #[tokio::test]
    async fn a_subscription_key_never_leaves_over_the_api() {
        let path = temp_config();
        let toml = "[system]\nhostname = \"fw\"\n\
             [update]\nchannel = \"enterprise\"\n\
             [[update.channels]]\nname = \"community\"\n\
             url = \"https://updates.example.test/community\"\n\
             public-key = \"file:/etc/sentinel/community.pem\"\n\
             [[update.channels]]\nname = \"enterprise\"\n\
             url = \"https://updates.example.test/enterprise\"\n\
             public-key = \"file:/etc/sentinel/enterprise.pem\"\n\
             subscription-key = \"velstra-ent-9f2c-SECRET\"\n";
        let a = Appliance::from_toml(toml).expect("the configuration parses");
        session::persist_appliance(&a, &path, false).unwrap();
        let st = state(path);

        let resp = router(st)
            .oneshot(get("/api/v1/config", Some(TOKEN)))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_string(resp).await;
        assert!(
            !body.contains("velstra-ent-9f2c-SECRET"),
            "GET /config leaked the subscription key: {body}"
        );
        let parsed: Value = serde_json::from_str(&body).expect("json");
        assert_eq!(
            parsed["update"]["channels"][1]["subscription-key"], REDACTED,
            "the key reads as redacted, not as absent: {body}"
        );
        // The rest of the channel is readable — only the entitlement is hidden.
        assert_eq!(parsed["update"]["channel"], "enterprise");
        assert_eq!(
            parsed["update"]["channels"][1]["url"],
            "https://updates.example.test/enterprise"
        );
    }

    #[tokio::test]
    async fn put_invalid_returns_validation_error_and_does_not_apply() {
        let path = seed("seed-host");
        let st = state(path.clone());
        // Structurally valid JSON, semantically invalid (a space + '!' in the
        // hostname) — must fail the SAME validation the CLI runs.
        let resp = router(st)
            .oneshot(put(
                "/api/v1/config",
                TOKEN,
                r#"{"system":{"hostname":"Bad Host!"}}"#,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let body = body_string(resp).await;
        assert!(
            body.contains("hostname"),
            "error should name the field: {body}"
        );
        // Not applied: the saved config is untouched.
        let still = Appliance::load(&path).unwrap();
        assert_eq!(still.system.hostname, "seed-host");
    }

    #[tokio::test]
    async fn put_valid_updates_the_saved_config() {
        let path = seed("seed-host");
        let st = state(path.clone());
        let resp = router(st.clone())
            .oneshot(put(
                "/api/v1/config",
                TOKEN,
                r#"{"system":{"hostname":"put-host"}}"#,
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        // The model on disk now reflects the PUT (proving it went through the
        // shared persist path).
        let saved = Appliance::load(&path).unwrap();
        assert_eq!(saved.system.hostname, "put-host");
        // And a subsequent GET returns the new config.
        let resp = router(st)
            .oneshot(get("/api/v1/config", Some(TOKEN)))
            .await
            .unwrap();
        let a = Appliance::from_json(&body_string(resp).await).unwrap();
        assert_eq!(a.system.hostname, "put-host");
    }

    // ---- audit 2026-10-26: what each caller may read --------------------

    /// A state over [`crate::redact::every_secret_fixture`], with the
    /// fixture's accounts minted: `(state, viewer token, read-write account
    /// token)`.
    fn secret_state() -> (Arc<ApiState>, String, String) {
        let path = temp_config();
        crate::redact::every_secret_fixture(&path);
        let mut configured = Arc::try_unwrap(state(path.clone())).ok().unwrap();
        configured.tokens_dir = path.parent().unwrap().join("tokens");
        sync_user_tokens(&configured).unwrap();
        let (viewer, vera) = (
            open_test_session(&configured, "viewer"),
            open_test_session(&configured, "vera"),
        );
        (Arc::new(configured), viewer, vera)
    }

    const MACHINE_CREDENTIALS: [&str; 2] = [
        "d5af4c516f58cbb252c954f76e2bbb2308dd6c689f562830ba1dbc967cb5313d",
        "zq-witness-credential-0123456789abcdefghij",
    ];

    /// CRITICAL #1 and HIGH #4: every door the configuration is read through,
    /// for a read-only account, carries none of the secrets in a configuration
    /// that has one in every secret-bearing field — and a read-write account
    /// never receives the machine credential.
    #[tokio::test]
    async fn no_door_hands_a_caller_a_secret_it_may_not_see() {
        let (st, viewer, vera) = secret_state();
        let secrets = crate::redact::every_secret_value(&Appliance::load(&st.config_path).unwrap());
        let app = router(st.clone());
        let leaked = |body: &str| -> Vec<String> {
            secrets
                .iter()
                .filter(|s| body.contains(s.as_str()))
                .cloned()
                .collect()
        };

        // `GET /config` is redacted for everybody, the OSPF/IS-IS/BFD and
        // MACsec keys included.
        for token in [viewer.as_str(), vera.as_str(), TOKEN] {
            let resp = app
                .clone()
                .oneshot(get("/api/v1/config", Some(token)))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let body = body_string(resp).await;
            assert_eq!(leaked(&body), Vec::<String>::new(), "GET /config");
        }

        // The full document: refused to a read-only account…
        let resp = app
            .clone()
            .oneshot(get("/api/v1/config/document", Some(&viewer)))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        // …given to a read-write account without any secret (P0-5b)…
        let resp = app
            .clone()
            .oneshot(get("/api/v1/config/document", Some(&vera)))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let document: Value = serde_json::from_str(&body_string(resp).await).unwrap();
        let toml = document["toml"].as_str().unwrap().to_string();
        for credential in MACHINE_CREDENTIALS {
            assert!(
                !toml.contains(credential),
                "{credential} reached an account"
            );
        }
        assert_eq!(
            leaked(&toml),
            Vec::<String>::new(),
            "no secret reaches an account"
        );
        assert!(toml.contains(REDACTED));
        // …and in full to the machine credential.
        let resp = app
            .clone()
            .oneshot(get("/api/v1/config/document", Some(TOKEN)))
            .await
            .unwrap();
        let full = body_string(resp).await;
        assert!(MACHINE_CREDENTIALS.iter().all(|c| full.contains(c)));

        // The account's copy, edited and sent back for review: the marker
        // means "unchanged", and the review diff does not print the credential
        // either.
        let edited = toml.replace("hostname = \"fixture\"", "hostname = \"edited\"");
        assert_ne!(edited, toml);
        let review = Request::builder()
            .method("POST")
            .uri("/api/v1/config/document")
            .header(header::AUTHORIZATION, format!("Bearer {vera}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({"toml": edited, "expected_revision": document["revision"], "validate_only": true})
                    .to_string(),
            ))
            .unwrap();
        let resp = app.clone().oneshot(review).await.unwrap();
        let status = resp.status();
        let body = body_string(resp).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body.contains("edited"), "{body}");
        for credential in MACHINE_CREDENTIALS {
            assert!(
                !body.contains(credential),
                "the review diff printed {credential}"
            );
        }
        let current = Appliance::load(&st.config_path).unwrap();
        let restored =
            Appliance::from_toml(&restore_withheld_secrets(&edited, &current).unwrap()).unwrap();
        assert_eq!(
            restored.system.config_sync.secret.as_deref(),
            Some(MACHINE_CREDENTIALS[0])
        );
        assert_eq!(
            restored
                .system
                .ha_witness
                .as_ref()
                .map(|w| w.secret.as_str()),
            Some(MACHINE_CREDENTIALS[1])
        );

        // Every `show` runs as a child told how much it may print — the
        // configuration views themselves are proven against the same fixture
        // in `redact::tests::every_rendered_view_withholds_what_the_caller_may_not_see`.
        let caller = |token: &str| resolve_caller(&st, token).unwrap();
        let none = axum::http::HeaderMap::new();
        let level = |token: &str, headers: &axum::http::HeaderMap| {
            let words = vec!["configuration".to_string(), "commands".to_string()];
            let command = show_command(
                Path::new("/bin/true"),
                &words,
                &st.config_path,
                show_disclosure(&caller(token), headers),
            );
            command
                .get_envs()
                .find(|(k, _)| *k == redact::ENV)
                .and_then(|(_, v)| v.map(|v| v.to_string_lossy().into_owned()))
        };
        assert_eq!(level(&viewer, &none).as_deref(), Some("secrets"));
        assert_eq!(level(&vera, &none).as_deref(), Some("secrets"));
        assert_eq!(level(TOKEN, &none), None);
        // The stack proxy's header only ever narrows.
        let mut narrowing = axum::http::HeaderMap::new();
        narrowing.insert(REDACT_HEADER, "secrets".parse().unwrap());
        assert_eq!(level(TOKEN, &narrowing).as_deref(), Some("secrets"));
        let mut widening = axum::http::HeaderMap::new();
        widening.insert(REDACT_HEADER, "machine-credential".parse().unwrap());
        assert_eq!(level(&viewer, &widening).as_deref(), Some("secrets"));
    }

    /// A request from `token`, with `body` as given.
    fn request_as(method: &str, uri: &str, token: &str, body: String) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .unwrap()
    }

    /// The document `token` is handed, as `(toml, revision)`.
    async fn document_for(app: &Router, token: &str) -> (String, Value) {
        let resp = app
            .clone()
            .oneshot(get("/api/v1/config/document", Some(token)))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let document: Value = serde_json::from_str(&body_string(resp).await).unwrap();
        (
            document["toml"].as_str().unwrap().to_string(),
            document["revision"].clone(),
        )
    }

    /// Review follow-up H1: hiding the machine credential from an account is
    /// pointless if the account can write a credential of its own choosing
    /// (and then present it), or keep the hidden one and point the peers it
    /// is sent to at another host. Neither is possible through any write door
    /// an account has; the machine caller still can.
    #[tokio::test]
    async fn an_account_cannot_choose_or_redirect_the_machine_credential() {
        let (st, _, vera) = secret_state();
        let app = router(st.clone());
        let before = Appliance::load(&st.config_path).unwrap();
        let (toml, revision) = document_for(&app, &vera).await;
        let refused = |status: StatusCode, body: &str, field: &str| {
            assert_eq!(status, StatusCode::FORBIDDEN, "{field}: {body}");
            assert!(body.contains(field), "names {field}: {body}");
            assert!(body.contains("sentinel configure"), "says how: {body}");
        };

        // The document door, in review and for real: a credential of the
        // account's own choosing, a peer of its choosing behind the restored
        // marker, a fingerprint, and the witness credential.
        let marker = format!("\"{REDACTED}\"");
        let chosen = "\"80a3a4bc4f25e32f0d8a8eb1ab92f3812bf84ab88f86310fee7ff92e056a9ca5\"";
        // The marker's first occurrence after a section header: both withheld
        // credentials read the same.
        let choose_in = |section: &str| {
            let (head, rest) = toml.split_once(section).unwrap();
            format!("{head}{section}{}", rest.replacen(&marker, chosen, 1))
        };
        let cases = [
            (
                choose_in("[system.config-sync]"),
                "system config-sync secret",
            ),
            (
                toml.replace("\"10.0.0.2\"", "\"203.0.113.66\""),
                "system config-sync peer",
            ),
            (
                toml.replace(
                    "[system.config-sync]",
                    "[system.config-sync]\npeer-fingerprint = \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"",
                ),
                "system config-sync peer-fingerprint",
            ),
            (
                choose_in("[system.ha-witness]"),
                "system ha-witness secret",
            ),
        ];
        for (edited, field) in &cases {
            assert_ne!(edited, &toml, "{field}: the case edits nothing");
            for validate_only in [true, false] {
                let resp = app
                    .clone()
                    .oneshot(request_as(
                        "POST",
                        "/api/v1/config/document",
                        &vera,
                        json!({"toml": edited, "expected_revision": revision, "validate_only": validate_only})
                            .to_string(),
                    ))
                    .await
                    .unwrap();
                let status = resp.status();
                refused(status, &body_string(resp).await, field);
            }
        }

        // The CLI door the console uses: the same verbs, the same refusal.
        for (script, field) in [
            (
                "set system config-sync secret 80a3a4bc4f25e32f0d8a8eb1ab92f3812bf84ab88f86310fee7ff92e056a9ca5\ncommit\n",
                "system config-sync secret",
            ),
            (
                "set system config-sync peer 203.0.113.66\ncommit\n",
                "system config-sync peer",
            ),
            ("delete system config-sync\ncommit\n", "system config-sync"),
        ] {
            let resp = app
                .clone()
                .oneshot(request_as(
                    "POST",
                    "/api/v1/configure",
                    &vera,
                    script.into(),
                ))
                .await
                .unwrap();
            let status = resp.status();
            refused(status, &body_string(resp).await, field);
        }

        // The whole-document PUT.
        let mut redirected = before.clone();
        redirected.system.config_sync.peers = vec!["203.0.113.66".into()];
        let resp = app
            .clone()
            .oneshot(request_as(
                "PUT",
                "/api/v1/config",
                &vera,
                serde_json::to_string(&redirected).unwrap(),
            ))
            .await
            .unwrap();
        let status = resp.status();
        refused(status, &body_string(resp).await, "system config-sync peer");

        let after = Appliance::load(&st.config_path).unwrap();
        assert_eq!(
            serde_json::to_value(&after.system).unwrap(),
            serde_json::to_value(&before.system).unwrap(),
            "nothing was written"
        );
        assert!(crate::safe_apply::status(&st.config_path).unwrap()["pending"].is_null());

        // An account's change to anything else still goes through, the
        // withheld credential riding along unchanged.
        let resp = app
            .clone()
            .oneshot(request_as(
                "POST",
                "/api/v1/config/document",
                &vera,
                json!({"toml": toml.replace("hostname = \"fixture\"", "hostname = \"edited\""), "expected_revision": revision})
                    .to_string(),
            ))
            .await
            .unwrap();
        let status = resp.status();
        let body = body_string(resp).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let pending: Value = serde_json::from_str(&body).unwrap();
        let resp = app
            .clone()
            .oneshot(request_as(
                "POST",
                "/api/v1/config/confirm",
                &vera,
                json!({"id": pending["pending"]["id"]}).to_string(),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let after = Appliance::load(&st.config_path).unwrap();
        assert_eq!(after.system.hostname, "edited");
        assert_eq!(
            serde_json::to_value(&after.system.config_sync).unwrap(),
            serde_json::to_value(&before.system.config_sync).unwrap()
        );

        // The machine caller — the peer that pairs and pushes — may still
        // change all of it.
        let (full, revision) = document_for(&app, TOKEN).await;
        let rotated = full
            .replace(
                MACHINE_CREDENTIALS[0],
                "24b3d443718c37122b372f916339ac94013df25fe4bad9754dcd79cacd50d670",
            )
            .replace("\"10.0.0.2\"", "\"10.0.0.9\"");
        let resp = app
            .clone()
            .oneshot(request_as(
                "POST",
                "/api/v1/config/document",
                TOKEN,
                json!({"toml": rotated, "expected_revision": revision}).to_string(),
            ))
            .await
            .unwrap();
        let status = resp.status();
        let body = body_string(resp).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let pending: Value = serde_json::from_str(&body).unwrap();
        let resp = app
            .clone()
            .oneshot(post_json(
                "/api/v1/config/confirm",
                json!({"id": pending["pending"]["id"]}),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let after = Appliance::load(&st.config_path).unwrap();
        assert_eq!(after.system.config_sync.peers, ["10.0.0.9"]);
        assert_eq!(
            after.system.config_sync.secret.as_deref(),
            Some("24b3d443718c37122b372f916339ac94013df25fe4bad9754dcd79cacd50d670")
        );
    }

    /// The comparison itself, field by field: what decides who holds the
    /// machine credential and where it is sent is named; everything else,
    /// and an unchanged value, is not.
    #[test]
    fn every_machine_trust_field_is_compared_old_against_new() {
        let paired = crate::ha::paired_fixture();
        let unchanged = |a: &Appliance| machine_trust_changes(&paired, a).unwrap();
        assert!(unchanged(&paired).is_empty());
        let mut other = paired.clone();
        other.system.hostname = "renamed".into();
        other.firewall.stateful = !other.firewall.stateful;
        assert!(unchanged(&other).is_empty());

        let pin = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=".to_string();
        type Edit = fn(&mut Appliance, &str);
        let edits: [(&str, Edit); 6] = [
            ("system config-sync secret", |a, _| {
                a.system.config_sync.secret = Some("another-credential-0123456789".into())
            }),
            ("system config-sync peer", |a, _| {
                a.system.config_sync.peers = vec!["203.0.113.66:8080".into()]
            }),
            ("system config-sync peer-fingerprint", |a, pin| {
                a.system.config_sync.peer_fingerprint = Some(pin.into())
            }),
            ("system ha management-fingerprint", |a, pin| {
                a.system.ha.as_mut().unwrap().management_fingerprint = Some(pin.into())
            }),
            ("system ha peer-identity management-endpoint", |a, _| {
                a.system
                    .ha
                    .as_mut()
                    .unwrap()
                    .peer_identity
                    .as_mut()
                    .unwrap()
                    .management_endpoint = "203.0.113.66:8080".into()
            }),
            (
                "system ha peer-identity management-fingerprint",
                |a, pin| {
                    a.system
                        .ha
                        .as_mut()
                        .unwrap()
                        .peer_identity
                        .as_mut()
                        .unwrap()
                        .management_fingerprint = pin.into()
                },
            ),
        ];
        for (field, edit) in edits {
            let mut next = paired.clone();
            edit(&mut next, &pin);
            assert_eq!(unchanged(&next), [field]);
        }

        let witness = |extra: &str| {
            Appliance::from_toml(&format!(
                "[system]\nhostname=\"witness\"\n[system.ha-witness]\nlisten=\"10.20.0.3:5440\"\ncluster=\"test-cluster-0123456789\"\n{extra}"
            ))
            .unwrap()
        };
        let keyed = witness(&format!("key=\"{}\"\n", "a".repeat(64)));
        assert_eq!(
            machine_trust_changes(&keyed, &witness(&format!("key=\"{}\"\n", "b".repeat(64))))
                .unwrap(),
            ["system ha-witness key"]
        );
        let legacy = witness("secret=\"abcdefghijklmnopqrstuvwxyz0123456789\"\n");
        assert_eq!(
            machine_trust_changes(&legacy, &keyed).unwrap(),
            ["system ha-witness secret", "system ha-witness key"]
        );
    }

    /// CRITICAL #2: the stack proxy forwards only plain `show` words, so no
    /// spelling of `..` reaches curl (which would resolve it before sending).
    #[test]
    fn a_stack_show_path_is_rebuilt_from_plain_words() {
        assert_eq!(stack_show_endpoint("ip/route").unwrap(), "show/ip/route");
        assert_eq!(
            stack_show_endpoint("/nat/cgnat/fd00:20::1/").unwrap(),
            "show/nat/cgnat/fd00:20::1"
        );
        assert_eq!(
            stack_show_endpoint("interfaces/eth0.100").unwrap(),
            "show/interfaces/eth0.100"
        );
        // Axum hands the handler the decoded path, so `%2e%2e` is `..` here
        // and an encoded slash is a separator; a `%` left over is refused.
        for bad in [
            "",
            "/",
            "..",
            "../config/document",
            "ip/../../config/document",
            "./status",
            "configuration%2f..%2fdocument",
            "%2e%2e",
            "ip route",
            "ip?x=1",
            "ip#frag",
            "ip\\..\\config",
        ] {
            assert!(stack_show_endpoint(bad).is_err(), "forwarded {bad:?}");
        }
    }

    #[tokio::test]
    async fn the_stack_proxy_refuses_traversal_before_reaching_the_peer() {
        let path = temp_config();
        let a = Appliance::from_toml(
            "[system]\nhostname=\"a\"\n[system.config-sync]\npeer=[\"10.0.0.2\"]\nsecret=\"shared-credential-0123456789\"\n",
        )
        .unwrap();
        session::persist_appliance(&a, &path, false).unwrap();
        let app = router(state(path));
        for uri in [
            "/api/v1/stack/10.0.0.2/show/%2e%2e/config/document",
            "/api/v1/stack/10.0.0.2/show/ip/%2E%2E/%2e%2e/config/document",
            "/api/v1/stack/10.0.0.2/show/ip%2f..%2f..%2fconfig%2fdocument",
        ] {
            let resp = app.clone().oneshot(get(uri, Some(TOKEN))).await.unwrap();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{uri}");
            let body = body_string(resp).await;
            assert!(body.contains("not a show word"), "{uri}: {body}");
        }
    }

    // ---- config-sync: machine only, compare-and-apply --------------------

    #[tokio::test]
    async fn config_sync_marker_failure_must_not_apply_or_acknowledge_policy() {
        let (mut incoming, local) = legacy_pair();
        incoming.interfaces[0].mtu = Some(1400);
        let st = sync_state(&local);
        let before = std::fs::read(&st.config_path).unwrap();
        // A real rename/type failure, independent of root permissions or NSS.
        std::fs::create_dir(synchronized_marker(&st)).unwrap();
        let base = crate::configsync::shared_revision(&local).unwrap();
        let response = router(st.clone())
            .oneshot(push(Some(&base), TOKEN, &incoming))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(std::fs::read(&st.config_path).unwrap(), before);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_first_syncs_cannot_both_overwrite_the_local_baseline() {
        let (mut first, local) = legacy_pair();
        first.interfaces[0].mtu = Some(1400);
        let mut second = first.clone();
        second.interfaces[0].mtu = Some(1300);
        let st = sync_state(&local);
        let app = router(st.clone());
        let (one, two) = tokio::join!(
            app.clone().oneshot(push(None, TOKEN, &first)),
            app.oneshot(push(None, TOKEN, &second))
        );
        let statuses = [one.unwrap().status(), two.unwrap().status()];
        assert_eq!(statuses.iter().filter(|s| **s == StatusCode::OK).count(), 1);
        assert_eq!(
            statuses
                .iter()
                .filter(|s| **s == StatusCode::CONFLICT)
                .count(),
            1
        );
        let saved = Appliance::load(&st.config_path).unwrap();
        assert_eq!(saved.system.hostname, local.system.hostname);
        assert_eq!(saved.interfaces[0].address, local.interfaces[0].address);
        assert_eq!(
            saved.interfaces[0].mtu,
            Some(if statuses[0] == StatusCode::OK {
                1400
            } else {
                1300
            })
        );
    }

    /// A session for `user` opened the way a sign-in opens one, under the
    /// grant the configuration gives it today: accounts have no standing token
    /// file any more, so a test that needs an account's bearer signs it in.
    fn open_test_session(state: &ApiState, user: &str) -> String {
        let appliance = state.appliance().unwrap();
        let (permission, grant) = crate::api_session::grant(&appliance, user, false).unwrap();
        crate::api_session::open(
            &state.tokens_dir,
            user,
            permission,
            false,
            grant,
            crate::aaa::unix_now(),
        )
        .unwrap()
    }

    fn sync_state(local: &Appliance) -> Arc<ApiState> {
        let path = temp_config();
        session::persist_appliance(local, &path, false).unwrap();
        let mut configured = Arc::try_unwrap(state(path.clone())).ok().unwrap();
        configured.tls_pin = Some("test-pin".into());
        configured.tokens_dir = path.parent().unwrap().join("tokens");
        sync_user_tokens(&configured).unwrap();
        Arc::new(configured)
    }

    fn legacy_pair() -> (Appliance, Appliance) {
        let member = |name: &str, own: &str, peer: &str, priority: u8| {
            Appliance::from_toml(&format!(
                "[system]\nhostname = \"{name}\"\n\
                 [system.config-sync]\npeer = [\"{peer}\"]\nsecret = \"{PEER_SECRET}\"\n\
                 [[system.group]]\nname = \"ops\"\npermission = \"read-write\"\n\
                 [[system.login]]\nusername = \"vera\"\ngroup = \"ops\"\n\
                 [[interface]]\nname = \"wan\"\naddress = \"{own}/24\"\nzone = \"wan\"\n\
                 [protocols]\nrouter-id = \"{own}\"\n\
                 [[protocols.vrrp]]\nname = \"cloud\"\ninterface = \"wan\"\nvrid = 42\n\
                 priority = {priority}\nvirtual-address = [\"10.43.0.254\"]\n"
            ))
            .unwrap()
        };
        (
            member("sentinel-a", "10.43.0.40", "10.43.0.41", 200),
            member("sentinel-b", "10.43.0.41", "10.43.0.40", 100),
        )
    }

    fn push(base: Option<&str>, token: &str, a: &Appliance) -> Request<Body> {
        let uri = match base {
            Some(base) => format!("/api/v1/config-sync?base={base}"),
            None => "/api/v1/config-sync".to_string(),
        };
        put(&uri, token, &serde_json::to_string(a).unwrap())
    }

    /// `request` as if it came over the network from `from`.
    fn from_source(mut request: Request<Body>, from: [u8; 4]) -> Request<Body> {
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from((from, 4000))));
        request
    }

    /// CTRL-01 / CTRL-09: an earlier release wrote the config-sync secret into
    /// the machine token file, so the string an HA peer presents was the
    /// full-access local credential — `PUT /api/v1/config`, `configure`, all
    /// of it. Even while such a file is still in place, the secret is now only
    /// the peer credential: it reads, it pushes config-sync, nothing else.
    #[tokio::test]
    async fn the_config_sync_secret_is_not_a_full_access_bearer() {
        let (a, b) = legacy_pair();
        let mut configured = Arc::try_unwrap(sync_state(&b)).ok().unwrap();
        configured.token = PEER_SECRET.into();
        let st = Arc::new(configured);
        let app = router(st.clone());
        let status = app
            .clone()
            .oneshot(get("/api/v1/status", Some(PEER_SECRET)))
            .await
            .unwrap()
            .status();
        assert_eq!(
            status,
            StatusCode::OK,
            "the stack view's read must keep working"
        );
        let mut replaced = b.clone();
        replaced.system.hostname = "taken-over".into();
        let resp = app
            .clone()
            .oneshot(put(
                "/api/v1/config",
                PEER_SECRET,
                &serde_json::to_string(&replaced).unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "the config-sync secret replaced the whole configuration: {}",
            body_string(resp).await
        );
        let resp = app
            .clone()
            .oneshot(request_as(
                "POST",
                "/api/v1/configure",
                PEER_SECRET,
                "set system hostname taken-over\ncommit\n".into(),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            Appliance::load(&st.config_path).unwrap().system.hostname,
            "sentinel-b"
        );
        // Synchronization itself still works with it.
        let base = crate::configsync::shared_revision(&a).unwrap();
        let mut changed = a.clone();
        changed.firewall.stateful = false;
        let resp = app
            .oneshot(push(Some(&base), PEER_SECRET, &changed))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{}", body_string(resp).await);
    }

    /// CTRL-01: thirty wrong bearers in a row used to be thirty 401s, never a
    /// 429 — online guessing ran at full speed. A source that keeps failing
    /// now gets 429 for its further failures; a valid credential from the
    /// same source is still served (a shared NAT or a flood must not lock out
    /// the operator or the HA peer); another source is unaffected.
    #[tokio::test]
    async fn wrong_bearers_from_one_source_are_throttled() {
        let app = router(state(seed("bearer-throttle")));
        let guesser = [198, 18, 1, 1];
        for n in 0..30 {
            let status = app
                .clone()
                .oneshot(from_source(
                    get("/api/v1/status", Some(&format!("guess-{n}"))),
                    guesser,
                ))
                .await
                .unwrap()
                .status();
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }
        let resp = app
            .clone()
            .oneshot(from_source(
                get("/api/v1/status", Some("guess-30")),
                guesser,
            ))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::TOO_MANY_REQUESTS,
            "a source that guessed thirty bearers was not throttled"
        );
        assert!(resp.headers().contains_key(header::RETRY_AFTER));
        let valid = app
            .clone()
            .oneshot(from_source(get("/api/v1/status", Some(TOKEN)), guesser))
            .await
            .unwrap()
            .status();
        assert_eq!(
            valid,
            StatusCode::OK,
            "a valid credential was refused for its source's failures"
        );
        let other = app
            .oneshot(from_source(
                get("/api/v1/status", Some(TOKEN)),
                [198, 18, 1, 2],
            ))
            .await
            .unwrap()
            .status();
        assert_eq!(other, StatusCode::OK);
    }

    /// Review of CTRL-01: sign-out sits outside the token middleware, and it
    /// used to tell "valid but not a session" (400) from "unknown" (401) and
    /// never throttle — an oracle for the peer secret. Now one answer, counted.
    #[tokio::test]
    async fn sign_out_is_not_a_guessing_oracle() {
        let (_, b) = legacy_pair();
        let app = router(sync_state(&b));
        let sign_out = |token: &str, from: [u8; 4]| {
            let request = Request::builder()
                .method("POST")
                .uri("/api/v1/sign-out")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap();
            let app = app.clone();
            async move {
                app.oneshot(from_source(request, from))
                    .await
                    .unwrap()
                    .status()
            }
        };
        let source = [198, 18, 3, 1];
        assert_eq!(
            sign_out(PEER_SECRET, source).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            sign_out("not-the-secret", source).await,
            StatusCode::UNAUTHORIZED
        );
        for n in 0..30 {
            let _ = sign_out(&format!("guess-{n}"), source).await;
        }
        assert_eq!(
            sign_out("guess-again", source).await,
            StatusCode::TOO_MANY_REQUESTS,
            "sign-out guesses were not throttled"
        );
    }

    /// Review of CTRL-01: a weak secret on an upgraded box is guessable
    /// online, so for it alone the failure lock also applies to the correct
    /// value — and the proof of it is not handed out at all.
    #[tokio::test]
    async fn a_weak_peer_secret_is_throttled_and_never_proved() {
        let (_, mut b) = legacy_pair();
        b.system.config_sync.secret = Some("summer2026".into());
        let st = sync_state(&b);
        let app = router(st.clone());
        let source = [198, 18, 4, 1];
        for n in 0..30 {
            let _ = app
                .clone()
                .oneshot(from_source(
                    get("/api/v1/status", Some(&format!("g{n}"))),
                    source,
                ))
                .await;
        }
        let right = app
            .clone()
            .oneshot(from_source(
                get("/api/v1/status", Some("summer2026")),
                source,
            ))
            .await
            .unwrap()
            .status();
        assert_eq!(right, StatusCode::TOO_MANY_REQUESTS);
        let proof = app
            .oneshot(get(&format!("/api/v1/ha/proof/{}", "c".repeat(64)), None))
            .await
            .unwrap()
            .status();
        assert_eq!(
            proof,
            StatusCode::CONFLICT,
            "a proof of a weak secret was handed out"
        );
    }

    /// Review of CTRL-09: enrollment handed the peer credential the full
    /// document — every account's password hash and TOTP secret, the AAA
    /// secrets — an offline crack away from an administrator login. The peer
    /// gets the enrollment view, whose revision a pairing then presents.
    #[tokio::test]
    async fn enrollment_withholds_account_and_directory_secrets_from_the_peer() {
        let (_, mut b) = legacy_pair();
        b.system.logins[0].hashed_password = Some(
            "$6$saltsalt$OdRfXGmQ1yHEzqpO9yyU7nl0lDmy6cNKTRxkC1Yw8n0tXWJ1kPGePJ9qx4XJgZp5vSBiv5LG1oWLy5O3Ck5Ob1".into(),
        );
        let st = sync_state(&b);
        let resp = router(st.clone())
            .oneshot(get("/api/v1/ha/enrollment", Some(PEER_SECRET)))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_string(resp).await;
        assert!(
            !body.contains("$6$saltsalt"),
            "a password hash reached the peer"
        );
        let document: Value = serde_json::from_str(&body).unwrap();
        let view: Appliance = serde_json::from_value(document["appliance"].clone()).unwrap();
        assert_eq!(
            document["revision"],
            crate::ha::revision(&view).unwrap(),
            "the view's own revision, so any pairing client finds it consistent"
        );
        // The machine token still sees the whole document.
        let full = body_string(
            router(st)
                .oneshot(get("/api/v1/ha/enrollment", Some(TOKEN)))
                .await
                .unwrap(),
        )
        .await;
        assert!(full.contains("$6$saltsalt"));
    }

    /// CTRL-01: the unauthenticated HA proof is an oracle keyed by the
    /// enrollment credential. One source may ask a handful of times (a pairing
    /// asks once per attempt), not harvest proofs without limit.
    #[tokio::test]
    async fn the_ha_proof_is_rate_limited_per_source() {
        let mut configured = Arc::try_unwrap(state(seed("proof-throttle"))).ok().unwrap();
        configured.tls_pin = Some("test-pin".into());
        let app = router(Arc::new(configured));
        let proof = |from: [u8; 4]| {
            let app = app.clone();
            async move {
                app.oneshot(from_source(
                    get(&format!("/api/v1/ha/proof/{}", "b".repeat(64)), None),
                    from,
                ))
                .await
                .unwrap()
                .status()
            }
        };
        let harvester = [198, 18, 2, 1];
        for _ in 0..10 {
            assert_eq!(proof(harvester).await, StatusCode::OK);
        }
        assert_eq!(
            proof(harvester).await,
            StatusCode::TOO_MANY_REQUESTS,
            "one source harvested more than ten enrollment proofs"
        );
        assert_eq!(proof([198, 18, 2, 2]).await, StatusCode::OK);
    }

    /// CTRL-01: the config-sync secret only had to be non-empty.
    #[tokio::test]
    async fn a_weak_config_sync_secret_is_refused_at_admission() {
        let path = seed("weak-secret");
        let mut candidate = Appliance::load(&path).unwrap();
        candidate.system.config_sync.secret = Some("summer2026".into());
        candidate.system.config_sync.peers = vec!["192.0.2.2".into()];
        let resp = router(state(path.clone()))
            .oneshot(put(
                "/api/v1/config",
                TOKEN,
                &serde_json::to_string(&candidate).unwrap(),
            ))
            .await
            .unwrap();
        let status = resp.status();
        let body = body_string(resp).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "a weak secret was admitted: {body}"
        );
        assert!(body.contains("sentinel ha secret generate"), "{body}");
        assert!(
            !body.contains("summer2026"),
            "the refusal echoed the secret: {body}"
        );
        assert!(
            Appliance::load(&path)
                .unwrap()
                .system
                .config_sync
                .secret
                .is_none()
        );
    }

    /// CTRL-09: a config-sync push could replace who manages the receiver —
    /// add an account with its own SSH key, point AAA at the sender's server,
    /// swap the update channel and its signing key, turn on SSH password
    /// authentication. The receiver now keeps all of that; the shared policy in
    /// the same push still applies.
    #[tokio::test]
    async fn a_config_sync_push_cannot_change_who_manages_the_receiver() {
        let (a, b) = legacy_pair();
        let st = sync_state(&b);
        let base = crate::configsync::shared_revision(&a).unwrap();
        let hostile = Appliance::from_toml(&format!(
            "{}\n[[system.login]]\nusername = \"mallory\"\ngroup = \"ops\"\n\
             ssh-key = [\"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl mallory\"]\n\
             [services.ssh]\npassword-authentication = true\n",
            a.to_toml().unwrap()
        ));
        let mut incoming = match hostile {
            Ok(incoming) => incoming,
            Err(e) => panic!("fixture: {e:#}"),
        };
        incoming.firewall.stateful = false;
        let resp = router(st.clone())
            .oneshot(push(Some(&base), TOKEN, &incoming))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{}", body_string(resp).await);
        let saved = Appliance::load(&st.config_path).unwrap();
        assert!(
            !saved.firewall.stateful,
            "the shared policy change did not apply"
        );
        let users: Vec<_> = saved
            .system
            .logins
            .iter()
            .map(|l| l.username.as_str())
            .collect();
        assert_eq!(users, ["vera"], "a config-sync peer added an account");
        assert!(!saved.services.ssh.password_authentication);
    }

    /// CTRL-10: the legacy merge kept the web listener but imported the
    /// sender's SSH listen address and BGP update-source, so the receiver's
    /// sshd could not bind (its next trial boot was never blessed) and its BGP
    /// session sourced an address it does not have.
    #[test]
    fn legacy_config_sync_keeps_the_receivers_session_sources() {
        let (a, b) = legacy_pair();
        let with_sources = |mut m: Appliance, own: &str| {
            m.services.ssh.listen_address = Some(own.into());
            m.protocols.bgp = Some(
                Appliance::from_toml(&format!(
                    "[system]\nhostname = \"x\"\n[protocols.bgp]\nlocal-as = 65001\n\
                     [[protocols.bgp.neighbor]]\naddress = \"10.43.0.1\"\nremote-as = 65000\n\
                     update-source = \"{own}\"\n"
                ))
                .unwrap()
                .protocols
                .bgp
                .unwrap(),
            );
            m
        };
        let a = with_sources(a, "10.43.0.40");
        let b = with_sources(b, "10.43.0.41");
        let merged = merge_synced_config(a, &b).unwrap();
        assert_eq!(
            merged.services.ssh.listen_address.as_deref(),
            Some("10.43.0.41")
        );
        assert_eq!(
            merged.protocols.bgp.unwrap().neighbors[0]
                .update_source
                .as_deref(),
            Some("10.43.0.41")
        );
    }

    /// What the receiver keeps of its own (CTRL-09, CTRL-10) must not count as
    /// a difference: members whose accounts, SSH settings or BGP source
    /// addresses differ keep synchronizing push after push, not only once —
    /// a kept field that still entered the shared revision turned every
    /// following push into a conflict.
    #[tokio::test]
    async fn members_that_keep_their_own_settings_keep_synchronizing() {
        let (a, b) = legacy_pair();
        let bgp = |own: &str| {
            Appliance::from_toml(&format!(
                "[system]\nhostname = \"x\"\n[protocols.bgp]\nlocal-as = 65001\n\
                 [[protocols.bgp.neighbor]]\naddress = \"10.43.0.1\"\nremote-as = 65000\n\
                 update-source = \"{own}\"\n"
            ))
            .unwrap()
            .protocols
            .bgp
        };
        let mut a = a;
        a.protocols.bgp = bgp("10.43.0.40");
        a.services.ssh.port = Some(2222);
        let mut b = b;
        b.protocols.bgp = bgp("10.43.0.41");
        b.services.ssh.port = Some(22);
        b.system.logins[0].ssh_keys = vec![
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl vera-on-b"
                .into(),
        ];
        assert_eq!(
            crate::configsync::shared_revision(&a).unwrap(),
            crate::configsync::shared_revision(&b).unwrap()
        );
        let st = sync_state(&b);
        let app = router(st.clone());
        let mut previous = a.clone();
        for step in 0..3 {
            let mut next = previous.clone();
            next.interfaces[0].mtu = Some(1400 + step);
            let base = crate::configsync::shared_revision(&previous).unwrap();
            let resp = app
                .clone()
                .oneshot(push(Some(&base), PEER_SECRET, &next))
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::OK,
                "push {step}: {}",
                body_string(resp).await
            );
            previous = next;
        }
        let saved = Appliance::load(&st.config_path).unwrap();
        assert_eq!(saved.interfaces[0].mtu, Some(1402));
        assert_eq!(saved.services.ssh.port, Some(22));
        assert_eq!(
            saved.protocols.bgp.unwrap().neighbors[0]
                .update_source
                .as_deref(),
            Some("10.43.0.41")
        );
    }

    /// MEDIUM #7: an account token, even a read-write one, cannot push a
    /// configuration past commit-confirm through the peer endpoint.
    #[tokio::test]
    async fn only_the_machine_credential_may_push_config_sync() {
        let (a, b) = legacy_pair();
        let st = sync_state(&b);
        let vera = open_test_session(&st, "vera");
        let base = crate::configsync::shared_revision(&a).unwrap();
        let mut changed = a.clone();
        changed.firewall.stateful = false;
        let app = router(st.clone());
        let resp = app
            .clone()
            .oneshot(push(Some(&base), vera.trim(), &changed))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert!(Appliance::load(&st.config_path).unwrap().firewall.stateful);
        let resp = app
            .oneshot(push(Some(&base), TOKEN, &changed))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{}", body_string(resp).await);
        assert!(!Appliance::load(&st.config_path).unwrap().firewall.stateful);
    }

    /// MEDIUM #7, second half: a push applies only on top of what the
    /// receiver still holds. Concurrent commits on both members used to
    /// swap the two configurations permanently.
    #[tokio::test]
    async fn config_sync_applies_only_on_the_base_the_receiver_holds() {
        let (a, b) = legacy_pair();
        // In sync: both members compute the same shared revision.
        let base = crate::configsync::shared_revision(&a).unwrap();
        assert_eq!(base, crate::configsync::shared_revision(&b).unwrap());
        let st = sync_state(&b);
        let app = router(st.clone());
        let saved = |st: &ApiState| Appliance::load(&st.config_path).unwrap();
        // Synchronized once already, so every push is compared.
        let resp = app
            .clone()
            .oneshot(push(Some(&base), TOKEN, &a))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(synchronized_marker(&st).exists());

        // The receiver committed something of its own meanwhile.
        let mut b_changed = b.clone();
        b_changed.firewall.stateful = false;
        session::persist_appliance(&b_changed, &st.config_path, false).unwrap();
        let mut a_changed = a.clone();
        a_changed.interfaces[0].mtu = Some(1400);
        // Stale base: refused, and the receiver keeps its own change.
        let resp = app
            .clone()
            .oneshot(push(Some(&base), TOKEN, &a_changed))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        assert!(!saved(&st).firewall.stateful);
        assert_eq!(saved(&st).interfaces[0].mtu, None);
        // No base at all (an older sender): refused the same way.
        let resp = app
            .clone()
            .oneshot(push(None, TOKEN, &a_changed))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CONFLICT);

        // The operator rolls the receiver back; the held push now applies on
        // the base it names (one of several, as an outbox sends them).
        session::persist_appliance(&b, &st.config_path, false).unwrap();
        let bases = format!("{},{base}", "0".repeat(64));
        let resp = app
            .clone()
            .oneshot(push(Some(&bases), TOKEN, &a_changed))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{}", body_string(resp).await);
        assert_eq!(saved(&st).interfaces[0].mtu, Some(1400));
        assert_eq!(saved(&st).system.hostname, "sentinel-b");

        // A re-sent push whose acknowledgement was lost: already held, so it
        // applies whatever base it names.
        let resp = app
            .clone()
            .oneshot(push(Some(&base), TOKEN, &a_changed))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let resp = app.oneshot(push(None, TOKEN, &a_changed)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    /// Two boxes set up for config-sync share no base yet: the first push a
    /// member receives is the synchronization itself, and only the first.
    #[tokio::test]
    async fn the_first_push_a_member_receives_synchronizes_it() {
        let (a, b) = legacy_pair();
        let mut unrelated = b.clone();
        unrelated.firewall.stateful = false;
        let st = sync_state(&unrelated);
        let app = router(st.clone());
        let mut a_changed = a.clone();
        a_changed.interfaces[0].mtu = Some(1400);
        let base = crate::configsync::shared_revision(&a).unwrap();
        let resp = app
            .clone()
            .oneshot(push(Some(&base), TOKEN, &a_changed))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{}", body_string(resp).await);
        let saved = Appliance::load(&st.config_path).unwrap();
        assert_eq!(saved.interfaces[0].mtu, Some(1400));
        assert!(
            saved.firewall.stateful,
            "the sender's policy replaced the receiver's"
        );
        // A member that has been synchronized compares from then on.
        let mut local = saved.clone();
        local.system.timezone = Some("UTC".into());
        session::persist_appliance(&local, &st.config_path, false).unwrap();
        let resp = app.oneshot(push(Some(&base), TOKEN, &a)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
    }

    /// Both members of a pair compute the same shared revision once in sync,
    /// whichever of them received last — the property the compare-and-apply
    /// above stands on.
    #[test]
    fn a_synchronized_pair_agrees_on_its_shared_revision() {
        use crate::configsync::shared_revision;
        // Legacy config-sync, both directions.
        let (a, b) = legacy_pair();
        let mut a2 = a.clone();
        a2.interfaces[0].mtu = Some(1400);
        let b2 = merge_synced_config(
            Appliance::from_json(&serde_json::to_string(&a2).unwrap()).unwrap(),
            &b,
        )
        .unwrap();
        assert_eq!(shared_revision(&a2).unwrap(), shared_revision(&b2).unwrap());
        assert_ne!(shared_revision(&a).unwrap(), shared_revision(&a2).unwrap());
        let mut b3 = b2.clone();
        b3.firewall.stateful = false;
        let a3 = merge_synced_config(b3.clone(), &a2).unwrap();
        assert_eq!(shared_revision(&a3).unwrap(), shared_revision(&b3).unwrap());

        // Paired HA, node 1 → node 2 and back.
        let primary = crate::ha::paired_fixture();
        let secondary = crate::ha::materialize_peer(primary.clone()).unwrap();
        assert_eq!(
            shared_revision(&primary).unwrap(),
            shared_revision(&secondary).unwrap()
        );
        let mut p2 = primary.clone();
        p2.interfaces[0].mtu = Some(1400);
        let s2 = merge_synced_config(p2.clone(), &secondary).unwrap();
        assert_eq!(shared_revision(&p2).unwrap(), shared_revision(&s2).unwrap());
        assert_ne!(
            shared_revision(&primary).unwrap(),
            shared_revision(&p2).unwrap()
        );
        let mut s3 = s2.clone();
        s3.firewall.stateful = false;
        let p3 = merge_synced_config(s3.clone(), &p2).unwrap();
        assert_eq!(shared_revision(&p3).unwrap(), shared_revision(&s3).unwrap());
    }

    #[tokio::test]
    async fn legacy_config_sync_preserves_distinct_management_endpoints_both_directions() {
        use crate::configsync::shared_revision;
        let (mut a, mut b) = legacy_pair();
        a.services.web.listen_address = Some("10.43.0.40".into());
        a.services.web.port = Some(8443);
        b.services.web.listen_address = Some("10.43.0.41".into());
        b.services.web.port = Some(9443);
        let base = shared_revision(&a).unwrap();
        assert_eq!(base, shared_revision(&b).unwrap());
        let a_state = sync_state(&a);
        let b_state = sync_state(&b);
        let mut a_changed = a.clone();
        a_changed.interfaces[0].mtu = Some(1400);
        let response = router(b_state.clone())
            .oneshot(push(Some(&base), TOKEN, &a_changed))
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "{}",
            body_string(response).await
        );
        let mut b_changed = Appliance::load(&b_state.config_path).unwrap();
        assert_eq!(b_changed.services.web.bind(), "10.43.0.41:9443");
        assert_eq!(b_changed.interfaces[0].mtu, Some(1400));
        assert_eq!(
            shared_revision(&a_changed).unwrap(),
            shared_revision(&b_changed).unwrap()
        );

        // A real reverse API push carries the backup's endpoint, but only its
        // shared policy is imported by the primary.
        b_changed.firewall.stateful = false;
        let response = router(a_state.clone())
            .oneshot(push(Some(&base), TOKEN, &b_changed))
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "{}",
            body_string(response).await
        );
        let a_received = Appliance::load(&a_state.config_path).unwrap();
        assert_eq!(a_received.services.web.bind(), "10.43.0.40:8443");
        assert!(!a_received.firewall.stateful);
        assert_eq!(a_received.interfaces[0].mtu, Some(1400));
        assert_eq!(
            shared_revision(&a_received).unwrap(),
            shared_revision(&b_changed).unwrap()
        );
    }

    #[test]
    fn legacy_management_endpoint_normalization_does_not_hide_web_security_policy() {
        use crate::configsync::shared_revision;
        let (mut a, mut b) = legacy_pair();
        a.services.web.listen_address = Some("127.0.0.1".into());
        a.services.web.port = Some(8443);
        b.services.web.listen_address = Some("10.43.0.41".into());
        b.services.web.port = Some(9443);
        assert_eq!(shared_revision(&a).unwrap(), shared_revision(&b).unwrap());
        for change in [0, 1, 2] {
            let mut incoming = a.clone();
            match change {
                0 => incoming.services.web.enable = true,
                1 => incoming.services.web.tls = false,
                _ => incoming.services.web.confirm_timeout = Some(180),
            }
            assert_ne!(
                shared_revision(&incoming).unwrap(),
                shared_revision(&b).unwrap()
            );
            let received = merge_synced_config(incoming.clone(), &b).unwrap();
            assert_eq!(received.services.web.bind(), "10.43.0.41:9443");
            assert_eq!(received.services.web.enable, incoming.services.web.enable);
            assert_eq!(received.services.web.tls, incoming.services.web.tls);
            assert_eq!(
                received.services.web.confirm_timeout,
                incoming.services.web.confirm_timeout
            );
            assert_eq!(
                shared_revision(&received).unwrap(),
                shared_revision(&incoming).unwrap()
            );
        }
    }

    // ---- browser-facing headers ------------------------------------------

    /// MEDIUM #19: every response carries the framing, sniffing, referrer and
    /// caching headers, and the console's policy admits exactly its own
    /// inline code.
    #[tokio::test]
    async fn every_response_carries_the_browser_security_headers() {
        let app = router(state(seed("headers")));
        let check = |resp: &Response, html: bool| {
            let h = resp.headers();
            assert_eq!(h[header::X_FRAME_OPTIONS], "DENY");
            assert_eq!(h[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
            assert_eq!(h[header::REFERRER_POLICY], "no-referrer");
            // CTRL-29: the console must not be downgradable to plaintext.
            assert_eq!(
                h.get(header::STRICT_TRANSPORT_SECURITY)
                    .and_then(|v| v.to_str().ok()),
                Some("max-age=31536000")
            );
            let csp = h[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
            assert!(csp.contains("frame-ancestors 'none'"), "{csp}");
            assert!(csp.starts_with("default-src 'none'"), "{csp}");
            assert_eq!(csp.contains("script-src"), html, "{csp}");
            assert!(
                !csp.contains("unsafe-inline") && !csp.contains("unsafe-eval"),
                "{csp}"
            );
        };
        let page = app.clone().oneshot(get("/", None)).await.unwrap();
        assert_eq!(page.status(), StatusCode::OK);
        check(&page, true);
        let csp = page.headers()[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap()
            .to_string();
        let html = body_string(page).await;
        // Each inline script and style block is admitted by its own hash.
        let inline = inline_sources(&html);
        assert_eq!(inline.scripts.len(), 2, "both console scripts were found");
        assert_eq!(inline.styles.len(), 1);
        assert!(!inline.style_attributes.is_empty());
        for body in inline.scripts.iter().chain(&inline.styles) {
            let digest = ring::digest::digest(&ring::digest::SHA256, body.as_bytes());
            let hash = base64::engine::general_purpose::STANDARD.encode(digest.as_ref());
            assert!(csp.contains(&format!("'sha256-{hash}'")), "{hash} missing");
        }
        // A browser hashes a style attribute after decoding entities; ours
        // have none, so the bytes hashed are the bytes it hashes.
        assert!(inline.style_attributes.iter().all(|v| !v.contains('&')));

        let authed = app
            .clone()
            .oneshot(get("/api/v1/status", Some(TOKEN)))
            .await
            .unwrap();
        check(&authed, false);
        assert_eq!(authed.headers()[header::CACHE_CONTROL], "no-store");
        let refused = app
            .clone()
            .oneshot(get("/api/v1/status", None))
            .await
            .unwrap();
        assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
        check(&refused, false);
        // A handler that chose its own caching keeps it.
        let icon = app.oneshot(get("/favicon.ico", None)).await.unwrap();
        assert_eq!(
            icon.headers()[header::CACHE_CONTROL],
            "public, max-age=86400"
        );
    }

    /// The policy has no allowance for inline event handlers or
    /// `javascript:` URLs, so the markup must not need one: a handler written
    /// as an attribute would silently stop working under it.
    #[test]
    fn the_console_markup_needs_no_inline_handlers() {
        let html = console_page().html.as_str();
        // The markup with every script and style body cut out.
        let mut markup = String::new();
        let mut rest = html;
        while let Some(at) = rest.find("<script") {
            markup.push_str(&rest[..at]);
            let end = rest[at..].find("</script>").unwrap() + at;
            rest = &rest[end + "</script>".len()..];
        }
        markup.push_str(rest);
        let lower = markup.to_ascii_lowercase();
        for (i, _) in lower.match_indices(" on") {
            let name: String = lower[i + 3..]
                .chars()
                .take_while(|c| c.is_ascii_lowercase())
                .collect();
            let after = &lower[i + 3 + name.len()..];
            assert!(
                name.is_empty() || !after.starts_with('='),
                "inline handler on{name}= in the console markup"
            );
        }
        assert!(!lower.contains("javascript:"));
    }
}
