use std::collections::HashMap;
use std::sync::Arc;

use anyhow::{anyhow, Result};
use iroh::address_lookup::{DiscoveryEvent, MdnsAddressLookup};
use iroh::endpoint::presets;
use iroh::{Endpoint, EndpointId};
use n0_future::StreamExt;
use tokio::sync::Mutex;

/// ALPN identifier for our protocol.
pub const ALPN: &[u8] = b"dkls23ctl/0";

/// Protocol-level tag baked into the mDNS service name. Includes the protocol
/// version so future incompatible changes don't collide with deployed peers.
const TOOL_TAG: &str = "dkls23ctl1";

/// Build the mDNS service name for a given key id.
///
/// We hash the (tool tag, key_id) pair so peers running other key generations
/// don't see each other, and so we don't depend on the user-provided key_id
/// being a valid DNS-SD label.
fn service_name_for(key_id: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(TOOL_TAG.as_bytes());
    hasher.update(b"|");
    hasher.update(key_id.as_bytes());
    let digest = hasher.finalize();
    let short = hex::encode(&digest.as_bytes()[..6]);
    format!("dkls23-{short}")
}

#[derive(Default)]
struct DiscoveredState {
    /// Iroh endpoint IDs that mDNS surfaced. May or may not have completed
    /// our hello handshake yet.
    seen: HashMap<EndpointId, ()>,
}

#[derive(Clone)]
pub struct Discovery {
    state: Arc<Mutex<DiscoveredState>>,
    endpoint: Endpoint,
}

impl Discovery {
    /// Create a new endpoint with mDNS discovery scoped to `key_id` and start
    /// the discovery background task.
    pub async fn start(key_id: &str) -> Result<Self> {
        let service_name = service_name_for(key_id);
        tracing::info!(service = %service_name, "starting mDNS service");

        let endpoint = Endpoint::builder(presets::Minimal)
            .alpns(vec![ALPN.to_vec()])
            .relay_mode(iroh::RelayMode::Disabled)
            .bind()
            .await
            .map_err(|e| anyhow!("bind iroh endpoint: {e}"))?;

        let mdns = MdnsAddressLookup::builder()
            .service_name(service_name)
            .build(endpoint.id())
            .map_err(|e| anyhow!("build mdns: {e}"))?;
        endpoint
            .address_lookup()
            .map_err(|e| anyhow!("attach mdns: {e}"))?
            .add(mdns.clone());

        let state = Arc::new(Mutex::new(DiscoveredState::default()));

        let discovery = Self {
            state: state.clone(),
            endpoint,
        };

        let mut events = mdns.subscribe().await;
        tokio::spawn(async move {
            while let Some(event) = events.next().await {
                match event {
                    DiscoveryEvent::Discovered { endpoint_info, .. } => {
                        let mut s = state.lock().await;
                        s.seen.insert(endpoint_info.endpoint_id, ());
                        tracing::debug!(
                            id = %endpoint_info.endpoint_id.fmt_short(),
                            count = s.seen.len(),
                            "mdns discovered peer"
                        );
                    }
                    DiscoveryEvent::Expired { endpoint_id } => {
                        let mut s = state.lock().await;
                        s.seen.remove(&endpoint_id);
                        tracing::debug!(id = %endpoint_id.fmt_short(), "mdns peer expired");
                    }
                    _ => {}
                }
            }
        });

        Ok(discovery)
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    pub async fn known_endpoints(&self) -> Vec<EndpointId> {
        self.state.lock().await.seen.keys().copied().collect()
    }

    pub async fn shutdown(self) {
        self.endpoint.close().await;
    }
}

