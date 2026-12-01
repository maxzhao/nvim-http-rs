use crate::spec::{redact_error_message, validate_proxy_url};
use crate::tls_pin::{
    build_capture_spki_tls_config, build_pinned_tls_config, parse_pinned_pubkey,
};
use reqwest::redirect::Policy as RedirectPolicy;
use reqwest::{Client, ClientBuilder, Proxy};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

pub const MAX_POOL_ENTRIES: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PoolKey {
    pub proxy_url: Option<String>,
    pub no_proxy: bool,
    pub allow_insecure: bool,
    pub pinned_pubkey: Option<String>,
    pub http1_only: bool,
    pub follow_redirects: bool,
    pub connect_timeout_ms: Option<u64>,
}

impl PoolKey {
    pub fn from_params(
        proxy: Option<&str>,
        no_proxy: bool,
        allow_insecure: bool,
        pinned_pubkey: Option<&str>,
        http1_only: bool,
        follow_redirects: bool,
        connect_timeout_ms: Option<u64>,
    ) -> Result<Self, (String, String)> {
        let effective_proxy = if no_proxy {
            None
        } else {
            match proxy.map(str::trim).filter(|s| !s.is_empty()) {
                Some(raw) => Some(
                    validate_proxy_url(raw).map_err(|msg| ("proxy".to_string(), msg))?,
                ),
                None => None,
            }
        };

        let canonical_pin = match pinned_pubkey {
            Some(raw) => {
                let (_, canonical) = parse_pinned_pubkey(raw)
                    .map_err(|msg| ("invalid_request".to_string(), msg))?;
                Some(canonical)
            }
            None => None,
        };

        let effective_no_proxy = no_proxy || effective_proxy.is_none();
        let normalized_connect_timeout = connect_timeout_ms.filter(|&ms| ms > 0);
        // When pinned_pubkey is set, allow_insecure is ignored (pinning verifier owns TLS).
        let effective_allow_insecure = if canonical_pin.is_some() {
            false
        } else {
            allow_insecure
        };

        Ok(Self {
            proxy_url: effective_proxy,
            no_proxy: effective_no_proxy,
            allow_insecure: effective_allow_insecure,
            pinned_pubkey: canonical_pin,
            http1_only,
            follow_redirects,
            connect_timeout_ms: normalized_connect_timeout,
        })
    }
}

pub struct ClientPool {
    entries: Mutex<VecDeque<(PoolKey, Client)>>,
    capacity: usize,
}

impl ClientPool {
    pub fn new(capacity: usize) -> Self {
        Self {
            entries: Mutex::new(VecDeque::with_capacity(capacity)),
            capacity: capacity.max(1),
        }
    }

    pub fn get_or_create(&self, key: &PoolKey) -> Result<Client, (String, String)> {
        {
            let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(pos) = guard.iter().position(|(k, _)| k == key) {
                let entry = guard.remove(pos).expect("position validated");
                let client = entry.1.clone();
                guard.push_back(entry);
                return Ok(client);
            }
        }

        let client = build_client(key)?;

        {
            let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(pos) = guard.iter().position(|(k, _)| k == key) {
                let entry = guard.remove(pos).expect("position validated");
                let existing = entry.1.clone();
                guard.push_back(entry);
                return Ok(existing);
            }
            if guard.len() >= self.capacity {
                guard.pop_front();
            }
            guard.push_back((key.clone(), client.clone()));
        }

        Ok(client)
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    #[cfg(test)]
    pub fn clear(&self) {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    #[cfg(test)]
    pub fn contains_connect_timeout(&self, ms: u64) -> bool {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .any(|(k, _)| k.connect_timeout_ms == Some(ms))
    }
}

fn apply_common_builder_options(
    mut builder: ClientBuilder,
    proxy_url: Option<&str>,
    no_proxy: bool,
    http1_only: bool,
    follow_redirects: bool,
    connect_timeout_ms: Option<u64>,
) -> Result<ClientBuilder, (String, String)> {
    let redirect_policy = if follow_redirects {
        RedirectPolicy::limited(10)
    } else {
        RedirectPolicy::none()
    };

    builder = builder
        .tcp_nodelay(true)
        .tcp_keepalive(Duration::from_secs(60))
        .pool_idle_timeout(Duration::from_secs(90))
        .redirect(redirect_policy);

    if no_proxy || proxy_url.is_none() {
        builder = builder.no_proxy();
    } else if let Some(url) = proxy_url {
        let proxy = Proxy::all(url).map_err(|e| {
            (
                "proxy".to_string(),
                format!(
                    "invalid proxy configuration: {}",
                    redact_error_message(&e.to_string())
                ),
            )
        })?;
        // Strip any process env proxy before adding the explicit proxy.
        builder = builder.no_proxy().proxy(proxy);
    }

    if http1_only {
        builder = builder.http1_only();
    } else {
        builder = builder.http2_adaptive_window(true);
    }

    if let Some(ms) = connect_timeout_ms.filter(|&m| m > 0) {
        builder = builder.connect_timeout(Duration::from_millis(ms));
    }

    Ok(builder)
}

fn build_client(key: &PoolKey) -> Result<Client, (String, String)> {
    let mut builder = apply_common_builder_options(
        ClientBuilder::new(),
        key.proxy_url.as_deref(),
        key.no_proxy,
        key.http1_only,
        key.follow_redirects,
        key.connect_timeout_ms,
    )?;

    if let Some(ref pin) = key.pinned_pubkey {
        let (expected_sha256, _) =
            parse_pinned_pubkey(pin).map_err(|msg| ("invalid_request".to_string(), msg))?;
        let tls_cfg = build_pinned_tls_config(expected_sha256, key.http1_only)?;
        builder = builder.use_preconfigured_tls(tls_cfg);
    } else {
        builder = builder.use_rustls_tls();
        if key.allow_insecure {
            builder = builder.danger_accept_invalid_certs(true);
        }
    }

    builder.build().map_err(|e| {
        let code = if key.proxy_url.is_some() {
            "proxy"
        } else {
            "request"
        };
        (
            code.to_string(),
            format!(
                "failed to build HTTP client: {}",
                redact_error_message(&e.to_string())
            ),
        )
    })
}

/// Constructs a one-shot `reqwest::Client` outside `GLOBAL_POOL` for unauthenticated
/// first-contact SPKI pin capture probes.
pub fn build_capture_spki_client(
    proxy: Option<&str>,
    no_proxy: bool,
    http1_only: bool,
    connect_timeout_ms: Option<u64>,
) -> Result<(Client, Arc<Mutex<Option<String>>>), (String, String)> {
    let effective_proxy = if no_proxy {
        None
    } else {
        match proxy.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => {
                Some(validate_proxy_url(raw).map_err(|msg| ("proxy".to_string(), msg))?)
            }
            None => None,
        }
    };
    let effective_no_proxy = no_proxy || effective_proxy.is_none();

    let (tls_cfg, captured_pin) = build_capture_spki_tls_config(http1_only)?;

    let builder = apply_common_builder_options(
        ClientBuilder::new(),
        effective_proxy.as_deref(),
        effective_no_proxy,
        http1_only,
        false, // capture_spki_pin always enforces RedirectPolicy::none()
        connect_timeout_ms,
    )?
    .pool_max_idle_per_host(0)
    .use_preconfigured_tls(tls_cfg);

    let client = builder.build().map_err(|e| {
        let code = if effective_proxy.is_some() {
            "proxy"
        } else {
            "request"
        };
        (
            code.to_string(),
            format!(
                "failed to build SPKI capture client: {}",
                redact_error_message(&e.to_string())
            ),
        )
    })?;

    Ok((client, captured_pin))
}

static GLOBAL_POOL: OnceLock<ClientPool> = OnceLock::new();

pub fn global_pool() -> &'static ClientPool {
    GLOBAL_POOL.get_or_init(|| ClientPool::new(MAX_POOL_ENTRIES))
}
