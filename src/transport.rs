//! Iroh-backed transport for dkls23.
//!
//! Each peer creates its own [`SimpleMessageRelay`]. The protocol task connects
//! to it via `coord.connect()`, getting a [`MessageRelay`] (Stream + Sink).
//!
//! The relay is the only thing the dkls23 protocol talks to. To make
//! peer-to-peer communication actually happen, we run a *bridge* per remote
//! peer that:
//!  - sends every published (full-body) message that originated locally to the
//!    remote, by intercepting the protocol-side relay,
//!  - injects every message that arrives from the remote into the local
//!    [`SimpleMessageRelay`] via [`SimpleMessageRelay::send`].
//!
//! Asks (header-only messages) are local — the local relay matches them with
//! later publishes.

use std::collections::BTreeMap;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::{anyhow, Context as _, Result};
use futures_util::{Sink, Stream};
use iroh::endpoint::Connection;
use iroh::{Endpoint, EndpointId};
use sl_mpc_mate::coord::simple::{MessageRelay as InnerRelay, SimpleMessageRelay};
use sl_mpc_mate::coord::{MessageSendError, Relay};
use sl_mpc_mate::message::MESSAGE_HEADER_SIZE;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, Mutex};
use tokio::task::JoinHandle;

use crate::discovery::{Discovery, ALPN};

/// Hello message for the application-level handshake on each new connection.
/// `aux` is an opaque JSON blob a command may use to advertise extra context
/// (e.g. that the peer holds an old key share).
#[derive(Clone, Debug)]
pub struct Hello {
    pub peer_id: String,
    pub key_id: String,
    pub aux: serde_json::Value,
}

impl Hello {
    pub fn encode(&self) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "peer_id": self.peer_id,
            "key_id": self.key_id,
            "aux": self.aux,
        }))
        .expect("serialize hello")
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let v: serde_json::Value = serde_json::from_slice(bytes).context("parse hello")?;
        let peer_id = v
            .get("peer_id")
            .and_then(|x| x.as_str())
            .ok_or_else(|| anyhow!("hello missing peer_id"))?
            .to_string();
        let key_id = v
            .get("key_id")
            .and_then(|x| x.as_str())
            .ok_or_else(|| anyhow!("hello missing key_id"))?
            .to_string();
        let aux = v.get("aux").cloned().unwrap_or(serde_json::Value::Null);
        Ok(Hello {
            peer_id,
            key_id,
            aux,
        })
    }
}

/// A connected, authenticated remote peer that completed the hello handshake.
#[derive(Debug, Clone)]
pub struct RemotePeer {
    pub endpoint_id: EndpointId,
    pub peer_id: String,
    pub aux: serde_json::Value,
}

/// Bundle that owns the local relay, the iroh endpoint, and all background
/// tasks driving message exchange with remotes.
pub struct Transport {
    pub coord: Arc<SimpleMessageRelay>,
    pub endpoint: Endpoint,
    /// Map keyed by remote peer_id (the application-level identifier).
    pub peers: BTreeMap<String, RemotePeer>,
    pub local_peer_id: String,
    pub key_id: String,
    /// Background tasks. Aborted on shutdown.
    tasks: Vec<JoinHandle<()>>,
    /// Sink-side intercept: protocol-published messages flow to here, then
    /// fan-out goes to each remote.
    intercept_tx: mpsc::UnboundedSender<Vec<u8>>,
}

impl Transport {
    /// Returns a [`Relay`] suitable for handing to dkls23. The relay tees every
    /// message the protocol publishes to the network bridge.
    pub fn relay(&self) -> InterceptRelay {
        InterceptRelay {
            inner: self.coord.connect(),
            intercept: self.intercept_tx.clone(),
        }
    }

    /// Sorted list of all peer ids in the protocol (us + remotes). Defines the
    /// canonical party-id assignment used by every peer.
    pub fn party_ordering(&self) -> Vec<String> {
        let mut all: Vec<String> = self.peers.keys().cloned().collect();
        all.push(self.local_peer_id.clone());
        all.sort();
        all
    }

    pub async fn shutdown(self) {
        for t in self.tasks {
            t.abort();
        }
        self.endpoint.close().await;
    }
}

/// Relay adapter: wraps the local [`MessageRelay`] but copies every full-body
/// outbound publish to the network fan-out channel.
pub struct InterceptRelay {
    inner: InnerRelay,
    intercept: mpsc::UnboundedSender<Vec<u8>>,
}

impl Stream for InterceptRelay {
    type Item = Vec<u8>;
    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.get_mut().inner).poll_next(cx)
    }
}

impl Sink<Vec<u8>> for InterceptRelay {
    type Error = MessageSendError;
    fn poll_ready(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.get_mut().inner).poll_ready(cx)
    }
    fn start_send(self: Pin<&mut Self>, item: Vec<u8>) -> Result<(), Self::Error> {
        let this = self.get_mut();
        // Tee published messages (have a body) to the network bridge.
        if item.len() > MESSAGE_HEADER_SIZE {
            let _ = this.intercept.send(item.clone());
        }
        Pin::new(&mut this.inner).start_send(item)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.get_mut().inner).poll_close(cx)
    }
}

impl Relay for InterceptRelay {}

/// Notification published by every connection-pair task once the hello
/// handshake completes successfully.
#[derive(Debug)]
struct PeerJoined {
    endpoint_id: EndpointId,
    peer_id: String,
    aux: serde_json::Value,
    /// Outbound queue for this remote. Messages written here are framed onto
    /// the wire by the connection's send task.
    out: mpsc::UnboundedSender<Vec<u8>>,
}

/// Wait until at least `quorum` peers (including us) are connected.
///
/// On success returns a [`Transport`] that is ready to drive a dkls23 protocol.
pub async fn rendezvous(
    discovery: &Discovery,
    key_id: &str,
    peer_id: &str,
    quorum: usize,
    poll: Duration,
) -> Result<Transport> {
    rendezvous_with_aux(discovery, key_id, peer_id, quorum, poll, serde_json::Value::Null).await
}

pub async fn rendezvous_with_aux(
    discovery: &Discovery,
    key_id: &str,
    peer_id: &str,
    quorum: usize,
    poll: Duration,
    our_aux: serde_json::Value,
) -> Result<Transport> {
    let endpoint = discovery.endpoint().clone();
    let our_id = endpoint.id();
    let coord = Arc::new(SimpleMessageRelay::new());

    // Channel for outbound publishes from the local relay.
    let (intercept_tx, mut intercept_rx) = mpsc::unbounded_channel::<Vec<u8>>();

    // List of per-remote outbound queues. Fan-out task pushes to each.
    let remote_outs: Arc<Mutex<Vec<mpsc::UnboundedSender<Vec<u8>>>>> =
        Arc::new(Mutex::new(vec![]));

    // Channel used by every pair task to announce a successful handshake.
    let (joined_tx, mut joined_rx) = mpsc::unbounded_channel::<PeerJoined>();

    let outs_for_fanout = remote_outs.clone();
    let fanout_task = tokio::spawn(async move {
        while let Some(msg) = intercept_rx.recv().await {
            let outs = outs_for_fanout.lock().await;
            tracing::trace!(len = msg.len(), peers = outs.len(), "fanout publish");
            for tx in outs.iter() {
                let _ = tx.send(msg.clone());
            }
        }
    });

    // Server side: accept inbound connections and spawn a pair task for each.
    let coord_for_accept = coord.clone();
    let endpoint_for_accept = endpoint.clone();
    let key_id_owned = key_id.to_string();
    let peer_id_owned = peer_id.to_string();
    let aux_for_accept = our_aux.clone();
    let outs_for_accept = remote_outs.clone();
    let joined_tx_for_accept = joined_tx.clone();
    let accept_task = tokio::spawn(async move {
        loop {
            let Some(incoming) = endpoint_for_accept.accept().await else {
                return;
            };
            let coord = coord_for_accept.clone();
            let key_id = key_id_owned.clone();
            let peer_id = peer_id_owned.clone();
            let aux = aux_for_accept.clone();
            let outs = outs_for_accept.clone();
            let joined_tx = joined_tx_for_accept.clone();
            tokio::spawn(async move {
                let conn = match incoming.await {
                    Ok(c) => c,
                    Err(e) => {
                        tracing::warn!("accept failed: {e}");
                        return;
                    }
                };
                let remote_id = conn.remote_id();
                if let Err(e) = run_pair(
                    conn, coord, &key_id, &peer_id, aux, remote_id, outs, joined_tx, false,
                )
                .await
                {
                    tracing::warn!(remote = %remote_id.fmt_short(), "inbound pair failed: {e}");
                }
            });
        }
    });

    // Client side: poll discovery and dial peers whose endpoint id sorts above
    // ours. (The complementary direction is handled by the accept task.)
    let endpoint_for_dial = endpoint.clone();
    let coord_for_dial = coord.clone();
    let discovery_clone = discovery.clone();
    let key_id_for_dial = key_id.to_string();
    let peer_id_for_dial = peer_id.to_string();
    let aux_for_dial = our_aux.clone();
    let outs_for_dial = remote_outs.clone();
    let joined_tx_for_dial = joined_tx.clone();
    let dial_task = tokio::spawn(async move {
        let mut dialed: BTreeMap<EndpointId, ()> = BTreeMap::new();
        loop {
            let candidates = discovery_clone.known_endpoints().await;
            for eid in candidates {
                if eid == our_id || dialed.contains_key(&eid) {
                    continue;
                }
                if our_id.as_bytes() >= eid.as_bytes() {
                    // The other side dials us.
                    continue;
                }
                dialed.insert(eid, ());
                let endpoint = endpoint_for_dial.clone();
                let coord = coord_for_dial.clone();
                let key_id = key_id_for_dial.clone();
                let peer_id = peer_id_for_dial.clone();
                let aux = aux_for_dial.clone();
                let outs = outs_for_dial.clone();
                let joined_tx = joined_tx_for_dial.clone();
                tokio::spawn(async move {
                    let conn = match endpoint.connect(eid, ALPN).await {
                        Ok(c) => c,
                        Err(e) => {
                            tracing::warn!(remote = %eid.fmt_short(), "connect failed: {e}");
                            return;
                        }
                    };
                    if let Err(e) = run_pair(
                        conn, coord, &key_id, &peer_id, aux, eid, outs, joined_tx, true,
                    )
                    .await
                    {
                        tracing::warn!(remote = %eid.fmt_short(), "outbound pair failed: {e}");
                    }
                });
            }
            tokio::time::sleep(poll).await;
        }
    });

    let mut peers: BTreeMap<String, RemotePeer> = BTreeMap::new();

    // Drain peer-joined notifications until we reach quorum.
    loop {
        if peers.len() + 1 >= quorum {
            break;
        }
        // Tick: surface progress every poll interval even if no new peer.
        tokio::select! {
            biased;
            joined = joined_rx.recv() => {
                let Some(j) = joined else { break; };
                if j.peer_id == peer_id {
                    tracing::warn!("ignoring remote with same peer_id={peer_id}");
                    continue;
                }
                let entry = peers.entry(j.peer_id.clone());
                if let std::collections::btree_map::Entry::Vacant(slot) = entry {
                    slot.insert(RemotePeer {
                        endpoint_id: j.endpoint_id,
                        peer_id: j.peer_id.clone(),
                        aux: j.aux.clone(),
                    });
                    {
                        let mut outs = remote_outs.lock().await;
                        outs.push(j.out);
                    }
                    tracing::info!(
                        peer = %j.peer_id,
                        eid = %j.endpoint_id.fmt_short(),
                        online = peers.len() + 1,
                        target = quorum,
                        "peer joined"
                    );
                } else {
                    tracing::debug!(peer = %j.peer_id, "duplicate join, ignoring");
                }
            }
            _ = tokio::time::sleep(poll) => {
                tracing::info!(
                    online = peers.len() + 1,
                    target = quorum,
                    "waiting for quorum"
                );
            }
        }
    }

    Ok(Transport {
        coord,
        endpoint,
        peers,
        local_peer_id: peer_id.to_string(),
        key_id: key_id.to_string(),
        tasks: vec![fanout_task, accept_task, dial_task],
        intercept_tx,
    })
}

/// Drive a single connection: hello exchange, then full-duplex framed I/O.
async fn run_pair(
    conn: Connection,
    coord: Arc<SimpleMessageRelay>,
    expected_key_id: &str,
    our_peer_id: &str,
    our_aux: serde_json::Value,
    remote_id: EndpointId,
    _remote_outs: Arc<Mutex<Vec<mpsc::UnboundedSender<Vec<u8>>>>>,
    joined_tx: mpsc::UnboundedSender<PeerJoined>,
    we_send_hello_first: bool,
) -> Result<()> {
    let (mut send, mut recv) = if we_send_hello_first {
        conn.open_bi().await.map_err(|e| anyhow!("open_bi: {e}"))?
    } else {
        conn.accept_bi()
            .await
            .map_err(|e| anyhow!("accept_bi: {e}"))?
    };

    let hello = Hello {
        peer_id: our_peer_id.to_string(),
        key_id: expected_key_id.to_string(),
        aux: our_aux,
    };
    write_frame(&mut send, &hello.encode())
        .await
        .context("write hello")?;
    let their_hello_bytes = read_frame(&mut recv).await.context("read hello")?;
    let their_hello = Hello::decode(&their_hello_bytes)?;
    if their_hello.key_id != expected_key_id {
        return Err(anyhow!(
            "remote key_id mismatch: got {}, want {}",
            their_hello.key_id,
            expected_key_id
        ));
    }
    if their_hello.peer_id == our_peer_id {
        return Err(anyhow!(
            "remote claims same peer_id={} as us",
            our_peer_id
        ));
    }

    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();

    // The rendezvous loop is responsible for inserting our out queue into
    // remote_outs (so it's done exactly once and only after the peer is
    // confirmed unique). We just hand it the sender via the join notification.
    let _ = joined_tx.send(PeerJoined {
        endpoint_id: remote_id,
        peer_id: their_hello.peer_id.clone(),
        aux: their_hello.aux.clone(),
        out: out_tx.clone(),
    });

    let coord_for_recv = coord.clone();
    let their_peer = their_hello.peer_id.clone();
    let their_peer_recv = their_peer.clone();
    let recv_task = tokio::spawn(async move {
        loop {
            match read_frame(&mut recv).await {
                Ok(bytes) => {
                    tracing::trace!(
                        from = %their_peer_recv,
                        len = bytes.len(),
                        "recv frame -> coord"
                    );
                    coord_for_recv.send(bytes);
                }
                Err(e) => {
                    tracing::debug!(from = %their_peer_recv, "recv loop ended: {e}");
                    break;
                }
            }
        }
    });

    let send_task = tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            tracing::trace!(to = %their_peer, len = msg.len(), "send frame");
            if let Err(e) = write_frame(&mut send, &msg).await {
                tracing::warn!("send frame failed: {e}");
                break;
            }
        }
        let _ = send.finish();
    });

    let _ = tokio::join!(recv_task, send_task);
    Ok(())
}

/// Frame format: 4-byte BE length prefix, then payload.
async fn write_frame<W: AsyncWriteExt + Unpin>(w: &mut W, msg: &[u8]) -> Result<()> {
    let len = u32::try_from(msg.len()).map_err(|_| anyhow!("frame too large"))?;
    w.write_all(&len.to_be_bytes()).await?;
    w.write_all(msg).await?;
    Ok(())
}

async fn read_frame<R: AsyncReadExt + Unpin>(r: &mut R) -> Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > 64 * 1024 * 1024 {
        return Err(anyhow!("frame too large: {len}"));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await?;
    Ok(buf)
}
