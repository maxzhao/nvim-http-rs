use crate::spec::{redact_error_message, validate_proxy_url};
use reqwest::redirect::Policy as RedirectPolicy;
use reqwest::{Client, ClientBuilder, Proxy};
use std::collections::VecDeque;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

pub const MAX_POOL_ENTRIES: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PoolKey {
    pub proxy_url: Option<String>,
    pub no_proxy: bool,
    pub allow_insecure: bool,
    pub http1_only: bool,
    pub follow_redirects: bool,
    pub connect_timeout_ms: Option<u64>,
}

impl PoolKey {
    pub fn from_params(
        proxy: Option<&str>,
        no_proxy: bool,
        allow_insecure: bool,
        http1_only: bool,
        follow_redirects: bool,
        connect_timeout_ms: Option<u64>,
    ) -> Result<Self, String> {
        let effective_proxy = if no_proxy {
            None
        } else {
            match proxy.map(str::trim).filter(|s| !s.is_empty()) {
                Some(raw) => Some(validate_proxy_url(raw)?),
                None => None,
            }
        };

        let effective_no_proxy = no_proxy || effective_proxy.is_none();
        let normalized_connect_timeout = connect_timeout_ms.filter(|&ms| ms > 0);

        Ok(Self {
            proxy_url: effective_proxy,
            no_proxy: effective_no_proxy,
            allow_insecure,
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
}

fn build_client(key: &PoolKey) -> Result<Client, (String, String)> {
    let redirect_policy = if key.follow_redirects {
        RedirectPolicy::limited(10)
    } else {
        RedirectPolicy::none()
    };

    let mut builder = ClientBuilder::new()
        .tcp_nodelay(true)
        .tcp_keepalive(Duration::from_secs(60))
        .pool_idle_timeout(Duration::from_secs(90))
        .redirect(redirect_policy)
        .use_rustls_tls();

    if key.no_proxy || key.proxy_url.is_none() {
        builder = builder.no_proxy();
    } else if let Some(ref proxy_url) = key.proxy_url {
        let proxy = Proxy::all(proxy_url).map_err(|e| {
            (
                "proxy".to_string(),
                format!(
                    "invalid proxy configuration: {}",
                    redact_error_message(&e.to_string())
                ),
            )
        })?;
        // Call no_proxy() first to strip any system env proxy before adding the explicit proxy.
        builder = builder.no_proxy().proxy(proxy);
    }

    if key.allow_insecure {
        builder = builder.danger_accept_invalid_certs(true);
    }

    if key.http1_only {
        builder = builder.http1_only();
    } else {
        builder = builder.http2_adaptive_window(true);
    }

    if let Some(ms) = key.connect_timeout_ms {
        builder = builder.connect_timeout(Duration::from_millis(ms));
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

static GLOBAL_POOL: OnceLock<ClientPool> = OnceLock::new();

pub fn global_pool() -> &'static ClientPool {
    GLOBAL_POOL.get_or_init(|| ClientPool::new(MAX_POOL_ENTRIES))
}
