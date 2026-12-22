//! Channel-based `Transport` implementation for Axum middleware.
//!
//! [`AxumTransport`] implements the BSV SDK [`Transport`] trait using Tokio
//! channels for message passing. Bounded oneshot registrations provide
//! per-request message correlation, and an `mpsc` channel feeds incoming
//! messages to the `Peer`.
//!
//! The primary handshake API ([`AxumTransport::try_register_pending`]) enforces
//! a configurable capacity cap (`DEFAULT_MAX_PENDING_HANDSHAKES = 1_000`) and
//! returns an RAII [`PendingRegistration`] guard keyed by a monotonic
//! registration ID, eliminating both per-request timer task exhaustion and ABA
//! cleanup races.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use tokio::sync::{mpsc, oneshot, Notify};
use tokio::task::AbortHandle;

use bsv::auth::error::AuthError;
use bsv::auth::transports::Transport;
use bsv::auth::types::AuthMessage;

use crate::error::AuthMiddlewareError;

/// Default pending-message timeout, matching the TS `CERTIFICATE_TIMEOUT_MS`
/// / `openNextHandlerTimeouts` duration (30 seconds).
pub const DEFAULT_PENDING_TIMEOUT: Duration = Duration::from_secs(30);

/// Default maximum number of concurrent pending handshake registrations,
/// matching TS `DEFAULT_MAX_PENDING_REQUESTS` (`1_000`).
pub const DEFAULT_MAX_PENDING_HANDSHAKES: usize = 1_000;

/// Minimum baseline capacity retained when compacting `AxumTransport::pending`.
const PENDING_SHRINK_BASELINE: usize = 64;

/// Hysteresis multiplier before shrinking `AxumTransport::pending`.
const PENDING_SHRINK_HYSTERESIS: usize = 4;

/// Maximum poll interval for the legacy `register_pending` sweeper while
/// legacy deadline entries exist, so dropped receivers are reclaimed promptly
/// rather than pinned for the full 30-second timeout.
const LEGACY_SWEEPER_MAX_POLL: Duration = Duration::from_millis(50);

/// Internal entry stored in the pending map.
struct PendingEntry {
    id: u64,
    sender: oneshot::Sender<AuthMessage>,
    /// Optional deadline populated only by deprecated [`AxumTransport::register_pending`].
    /// Primary RAII registrations ([`AxumTransport::try_register_pending`]) have
    /// `deadline: None` and are cleaned up synchronously on drop.
    deadline: Option<Instant>,
}

type PendingMap = Arc<Mutex<HashMap<String, PendingEntry>>>;

fn shrink_pending_map(map: &mut HashMap<String, PendingEntry>) {
    let target = map.len().max(PENDING_SHRINK_BASELINE);
    if map.capacity() > target.saturating_mul(PENDING_SHRINK_HYSTERESIS) {
        map.shrink_to(target);
    }
}

/// Remove any entries whose receiver was dropped or whose legacy deadline has
/// elapsed, then compact the backing hash table if sparse. Returns the earliest
/// remaining legacy deadline, if any.
fn sweep_pending_map(map: &mut HashMap<String, PendingEntry>, now: Instant) -> Option<Instant> {
    let before = map.len();
    map.retain(|_, entry| {
        if entry.sender.is_closed() {
            return false;
        }
        entry.deadline.is_none_or(|deadline| now < deadline)
    });
    if map.len() != before || map.is_empty() {
        shrink_pending_map(map);
    }
    map.values().filter_map(|entry| entry.deadline).min()
}

/// RAII handle for a bounded pending handshake registration on [`AxumTransport`].
///
/// Dropping this guard synchronously removes its exact `(key, id)` registration
/// from the pending map (zero spawned cleanup tasks and immune to ABA races).
pub struct PendingRegistration {
    pending: PendingMap,
    key: String,
    id: u64,
    rx: Option<oneshot::Receiver<AuthMessage>>,
    timeout: Duration,
}

impl PendingRegistration {
    /// Attempt to receive an immediately available reply without waiting.
    ///
    /// # Errors
    /// Returns [`oneshot::error::TryRecvError`] if no reply has been sent yet
    /// or the sender was dropped.
    pub fn try_recv(&mut self) -> Result<AuthMessage, oneshot::error::TryRecvError> {
        match self.rx.as_mut() {
            Some(rx) => rx.try_recv(),
            None => Err(oneshot::error::TryRecvError::Closed),
        }
    }

    /// Await the correlated reply up to the transport's configured pending timeout.
    ///
    /// # Errors
    /// Returns [`AuthMiddlewareError::RequestTimeout`] on expiry or
    /// [`AuthMiddlewareError::Transport`] if the reply channel closed before
    /// delivery.
    pub async fn recv_with_timeout(mut self) -> Result<AuthMessage, AuthMiddlewareError> {
        let Some(rx) = self.rx.take() else {
            return Err(AuthMiddlewareError::Transport(
                "pending registration receiver already consumed".to_string(),
            ));
        };
        match tokio::time::timeout(self.timeout, rx).await {
            Ok(Ok(msg)) => Ok(msg),
            Ok(Err(_)) => Err(AuthMiddlewareError::Transport(
                "handshake response channel dropped".to_string(),
            )),
            Err(_) => Err(AuthMiddlewareError::RequestTimeout),
        }
    }
}

impl std::fmt::Debug for PendingRegistration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingRegistration")
            .field("id", &self.id)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl Drop for PendingRegistration {
    fn drop(&mut self) {
        let mut guard = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.get(&self.key).is_some_and(|e| e.id == self.id) {
            let _ = guard.remove(&self.key);
            shrink_pending_map(&mut guard);
        }
    }
}

/// Channel-based transport bridging Axum requests and the BSV SDK `Peer`.
///
/// Stores a bounded map of pending oneshot senders keyed by nonce for
/// per-request message correlation. The `subscribe()` method returns an `mpsc`
/// receiver for the `Peer` to consume incoming messages.
pub struct AxumTransport {
    /// Pending response senders keyed by `nonce`/`request_id`.
    pending: PendingMap,
    /// Monotonic registration ID generator preventing ABA removal races.
    next_id: AtomicU64,
    /// Sender for feeding incoming messages to the Peer's subscription channel.
    incoming_tx: mpsc::Sender<AuthMessage>,
    /// Receiver taken once by the Peer via `subscribe()`.
    incoming_rx: Mutex<Option<mpsc::Receiver<AuthMessage>>>,
    /// Timeout applied to each pending registration. Defaults to 30s.
    pending_timeout: Duration,
    /// Maximum number of concurrent pending registrations. Defaults to 1,000.
    max_pending: usize,
    /// Wakeup signal for the lazy shared sweeper used only by deprecated `register_pending`.
    sweeper_notify: Arc<Notify>,
    /// Drop-cancelled abort handle for the lazy legacy sweeper task, if active.
    sweeper: Mutex<Option<AbortHandle>>,
}

impl Drop for AxumTransport {
    fn drop(&mut self) {
        if let Some(handle) = self
            .sweeper
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            handle.abort();
        }
    }
}

impl std::fmt::Debug for AxumTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AxumTransport")
            .field("pending_len", &self.pending_len())
            .field("max_pending", &self.max_pending)
            .field("pending_timeout", &self.pending_timeout)
            .finish_non_exhaustive()
    }
}

/// Backwards-compatibility alias for [`AxumTransport`].
#[deprecated(since = "0.5.1", note = "renamed to AxumTransport")]
pub type ActixTransport = AxumTransport;

impl Default for AxumTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl AxumTransport {
    /// Create a new transport with an internal `mpsc` channel, the default
    /// 30-second pending-message timeout, and the default 1,000-entry cap.
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(DEFAULT_PENDING_TIMEOUT, DEFAULT_MAX_PENDING_HANDSHAKES)
    }

    /// Create a new transport with a custom pending-message timeout and the
    /// default 1,000-entry pending cap.
    #[must_use]
    pub fn with_timeout(pending_timeout: Duration) -> Self {
        Self::with_limits(pending_timeout, DEFAULT_MAX_PENDING_HANDSHAKES)
    }

    /// Create a new transport with explicit pending timeout and maximum
    /// concurrent pending registration limit.
    #[must_use]
    pub fn with_limits(pending_timeout: Duration, max_pending: usize) -> Self {
        let (tx, rx) = mpsc::channel(1024);
        Self {
            pending: Arc::new(Mutex::new(HashMap::new())),
            next_id: AtomicU64::new(1),
            incoming_tx: tx,
            incoming_rx: Mutex::new(Some(rx)),
            pending_timeout,
            max_pending: max_pending.max(1),
            sweeper_notify: Arc::new(Notify::new()),
            sweeper: Mutex::new(None),
        }
    }

    /// Return the configured pending-message timeout.
    #[must_use]
    pub fn pending_timeout(&self) -> Duration {
        self.pending_timeout
    }

    /// Return the configured maximum number of concurrent pending registrations.
    #[must_use]
    pub fn max_pending(&self) -> usize {
        self.max_pending
    }

    /// Return the current number of pending registrations.
    #[must_use]
    pub fn pending_len(&self) -> usize {
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Return the allocated bucket capacity of the internal pending map.
    #[must_use]
    pub fn pending_capacity(&self) -> usize {
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .capacity()
    }

    /// Reclaim closed or expired pending entries and compact the pending map
    /// if its allocated capacity has grown far beyond its active length.
    pub(crate) fn maintain_pending(&self) {
        let mut guard = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        let _ = sweep_pending_map(&mut guard, Instant::now());
    }

    fn ensure_legacy_sweeper(&self) {
        let mut sweeper_slot = self.sweeper.lock().unwrap_or_else(PoisonError::into_inner);
        if sweeper_slot
            .as_ref()
            .is_some_and(|handle| !handle.is_finished())
        {
            drop(sweeper_slot);
            self.sweeper_notify.notify_one();
            return;
        }
        let weak_pending: Weak<Mutex<HashMap<String, PendingEntry>>> =
            Arc::downgrade(&self.pending);
        let notify = Arc::clone(&self.sweeper_notify);
        let handle = tokio::spawn(async move {
            loop {
                let Some(pending) = weak_pending.upgrade() else {
                    break;
                };
                let next_deadline = {
                    let mut guard = pending.lock().unwrap_or_else(PoisonError::into_inner);
                    sweep_pending_map(&mut guard, Instant::now())
                };
                let Some(deadline) = next_deadline else {
                    // No legacy deadline entries remain; exit cleanly so idle
                    // transports never keep a background sweeper task alive.
                    break;
                };
                let wait = deadline
                    .saturating_duration_since(Instant::now())
                    .min(LEGACY_SWEEPER_MAX_POLL);
                if wait.is_zero() {
                    tokio::task::yield_now().await;
                } else {
                    tokio::select! {
                        () = tokio::time::sleep(wait) => {}
                        () = notify.notified() => {}
                    }
                }
            }
        });
        *sweeper_slot = Some(handle.abort_handle());
    }

    /// Register a bounded pending waiter by nonce, returning an RAII
    /// [`PendingRegistration`] that removes its exact registration on drop.
    ///
    /// Does not spawn any background timer tasks, rejects duplicate in-flight
    /// nonces rather than overwriting an active caller, and is immune to ABA
    /// removal races.
    ///
    /// # Errors
    /// - Returns [`AuthMiddlewareError::MalformedRequest`] (`400 ERR_AUTH_MALFORMED`)
    ///   if an in-flight registration already exists for `nonce`.
    /// - Returns [`AuthMiddlewareError::CapacityExceeded`] (`503 ERR_AUTH_CAPACITY`)
    ///   when `max_pending` is reached.
    pub fn try_register_pending(
        &self,
        nonce: String,
    ) -> Result<PendingRegistration, AuthMiddlewareError> {
        let (tx, rx) = oneshot::channel();
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);

        let mut guard = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.contains_key(&nonce) || guard.len() >= self.max_pending {
            let _ = sweep_pending_map(&mut guard, Instant::now());
        }
        if guard.contains_key(&nonce) {
            return Err(AuthMiddlewareError::MalformedRequest(
                "duplicate in-flight authentication nonce".to_string(),
            ));
        }
        if guard.len() >= self.max_pending {
            return Err(AuthMiddlewareError::CapacityExceeded);
        }

        let entry = PendingEntry {
            id,
            sender: tx,
            deadline: None,
        };
        guard.insert(nonce.clone(), entry);
        drop(guard);

        Ok(PendingRegistration {
            pending: Arc::clone(&self.pending),
            key: nonce,
            id,
            rx: Some(rx),
            timeout: self.pending_timeout,
        })
    }

    /// Register a pending request by nonce, returning a oneshot receiver that
    /// resolves when the `Peer` sends a response for this nonce.
    ///
    /// Prefer [`Self::try_register_pending`] for handshake handlers: this
    /// deprecated compatibility helper relies on a lazy shared deadline
    /// sweeper (aborted on transport drop) rather than synchronous RAII drop
    /// cleanup, and returns an immediately closed receiver if `max_pending` is
    /// saturated.
    #[deprecated(
        since = "0.5.1",
        note = "use try_register_pending for RAII zero-task cleanup"
    )]
    #[allow(clippy::unused_async)]
    pub async fn register_pending(&self, nonce: String) -> oneshot::Receiver<AuthMessage> {
        let (tx, rx) = oneshot::channel();
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let now = Instant::now();

        let mut guard = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        if !guard.contains_key(&nonce) && guard.len() >= self.max_pending {
            let _ = sweep_pending_map(&mut guard, now);
            if guard.len() >= self.max_pending {
                drop(tx);
                return rx;
            }
        }

        let entry = PendingEntry {
            id,
            sender: tx,
            deadline: Some(now + self.pending_timeout),
        };
        let _ = guard.insert(nonce, entry);
        drop(guard);

        self.ensure_legacy_sweeper();

        rx
    }

    /// Feed an incoming auth message to the Peer's subscription channel with
    /// bounded backpressure timeout.
    ///
    /// # Errors
    /// Returns [`AuthMiddlewareError::CapacityExceeded`] if the inbound peer
    /// queue remains full past `pending_timeout`, or
    /// [`AuthMiddlewareError::Transport`] if the channel is closed.
    pub async fn feed_incoming(&self, message: AuthMessage) -> Result<(), AuthMiddlewareError> {
        self.incoming_tx
            .send_timeout(message, self.pending_timeout)
            .await
            .map_err(|e| match e {
                mpsc::error::SendTimeoutError::Timeout(_) => AuthMiddlewareError::CapacityExceeded,
                mpsc::error::SendTimeoutError::Closed(_) => {
                    AuthMiddlewareError::Transport("incoming peer channel closed".to_string())
                }
            })
    }
}

#[async_trait]
impl Transport for AxumTransport {
    async fn send(&self, message: AuthMessage) -> Result<(), AuthError> {
        // The Peer sets your_nonce on outgoing messages to correlate with the
        // original request nonce. Fall back to initial_nonce if your_nonce is absent.
        let key = message
            .your_nonce
            .as_deref()
            .or(message.initial_nonce.as_deref())
            .ok_or_else(|| {
                AuthError::TransportError(
                    "message has no your_nonce or initial_nonce for correlation".to_string(),
                )
            })?
            .to_string();

        let (entry, had_deadline) = {
            let mut guard = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
            let entry = guard.remove(&key).ok_or_else(|| {
                AuthError::TransportError(format!("no pending request for nonce: {key}"))
            })?;
            let had_deadline = entry.deadline.is_some();
            shrink_pending_map(&mut guard);
            (entry, had_deadline)
        };

        if had_deadline {
            self.sweeper_notify.notify_one();
        }

        // Deliver the message. If the receiver was dropped, ignore the error.
        let _ = entry.sender.send(message);
        Ok(())
    }

    fn subscribe(&self) -> mpsc::Receiver<AuthMessage> {
        if let Some(rx) = self
            .incoming_rx
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            rx
        } else {
            tracing::error!(
                "AxumTransport::subscribe() called more than once; returning closed receiver"
            );
            let (_tx, rx) = mpsc::channel(1);
            rx
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bsv::auth::peer::Peer;
    use bsv::auth::types::MessageType;
    use bsv::wallet::error::WalletError;
    use bsv::wallet::interfaces::*;

    /// Minimal mock wallet for transport tests.
    struct MockWallet;

    #[async_trait]
    impl WalletInterface for MockWallet {
        async fn create_action(
            &self,
            _args: CreateActionArgs,
            _originator: Option<&str>,
        ) -> Result<CreateActionResult, WalletError> {
            unimplemented!()
        }
        async fn sign_action(
            &self,
            _args: SignActionArgs,
            _originator: Option<&str>,
        ) -> Result<SignActionResult, WalletError> {
            unimplemented!()
        }
        async fn abort_action(
            &self,
            _args: AbortActionArgs,
            _originator: Option<&str>,
        ) -> Result<AbortActionResult, WalletError> {
            unimplemented!()
        }
        async fn list_actions(
            &self,
            _args: ListActionsArgs,
            _originator: Option<&str>,
        ) -> Result<ListActionsResult, WalletError> {
            unimplemented!()
        }
        async fn internalize_action(
            &self,
            _args: InternalizeActionArgs,
            _originator: Option<&str>,
        ) -> Result<InternalizeActionResult, WalletError> {
            unimplemented!()
        }
        async fn list_outputs(
            &self,
            _args: ListOutputsArgs,
            _originator: Option<&str>,
        ) -> Result<ListOutputsResult, WalletError> {
            unimplemented!()
        }
        async fn relinquish_output(
            &self,
            _args: RelinquishOutputArgs,
            _originator: Option<&str>,
        ) -> Result<RelinquishOutputResult, WalletError> {
            unimplemented!()
        }
        async fn get_public_key(
            &self,
            _args: GetPublicKeyArgs,
            _originator: Option<&str>,
        ) -> Result<GetPublicKeyResult, WalletError> {
            unimplemented!()
        }
        async fn reveal_counterparty_key_linkage(
            &self,
            _args: RevealCounterpartyKeyLinkageArgs,
            _originator: Option<&str>,
        ) -> Result<RevealCounterpartyKeyLinkageResult, WalletError> {
            unimplemented!()
        }
        async fn reveal_specific_key_linkage(
            &self,
            _args: RevealSpecificKeyLinkageArgs,
            _originator: Option<&str>,
        ) -> Result<RevealSpecificKeyLinkageResult, WalletError> {
            unimplemented!()
        }
        async fn encrypt(
            &self,
            _args: EncryptArgs,
            _originator: Option<&str>,
        ) -> Result<EncryptResult, WalletError> {
            unimplemented!()
        }
        async fn decrypt(
            &self,
            _args: DecryptArgs,
            _originator: Option<&str>,
        ) -> Result<DecryptResult, WalletError> {
            unimplemented!()
        }
        async fn create_hmac(
            &self,
            _args: CreateHmacArgs,
            _originator: Option<&str>,
        ) -> Result<CreateHmacResult, WalletError> {
            unimplemented!()
        }
        async fn verify_hmac(
            &self,
            _args: VerifyHmacArgs,
            _originator: Option<&str>,
        ) -> Result<VerifyHmacResult, WalletError> {
            unimplemented!()
        }
        async fn create_signature(
            &self,
            _args: CreateSignatureArgs,
            _originator: Option<&str>,
        ) -> Result<CreateSignatureResult, WalletError> {
            unimplemented!()
        }
        async fn verify_signature(
            &self,
            _args: VerifySignatureArgs,
            _originator: Option<&str>,
        ) -> Result<VerifySignatureResult, WalletError> {
            unimplemented!()
        }
        async fn acquire_certificate(
            &self,
            _args: AcquireCertificateArgs,
            _originator: Option<&str>,
        ) -> Result<Certificate, WalletError> {
            unimplemented!()
        }
        async fn list_certificates(
            &self,
            _args: ListCertificatesArgs,
            _originator: Option<&str>,
        ) -> Result<ListCertificatesResult, WalletError> {
            unimplemented!()
        }
        async fn prove_certificate(
            &self,
            _args: ProveCertificateArgs,
            _originator: Option<&str>,
        ) -> Result<ProveCertificateResult, WalletError> {
            unimplemented!()
        }
        async fn relinquish_certificate(
            &self,
            _args: RelinquishCertificateArgs,
            _originator: Option<&str>,
        ) -> Result<RelinquishCertificateResult, WalletError> {
            unimplemented!()
        }
        async fn discover_by_identity_key(
            &self,
            _args: DiscoverByIdentityKeyArgs,
            _originator: Option<&str>,
        ) -> Result<DiscoverCertificatesResult, WalletError> {
            unimplemented!()
        }
        async fn discover_by_attributes(
            &self,
            _args: DiscoverByAttributesArgs,
            _originator: Option<&str>,
        ) -> Result<DiscoverCertificatesResult, WalletError> {
            unimplemented!()
        }
        async fn is_authenticated(
            &self,
            _originator: Option<&str>,
        ) -> Result<AuthenticatedResult, WalletError> {
            unimplemented!()
        }
        async fn wait_for_authentication(
            &self,
            _originator: Option<&str>,
        ) -> Result<AuthenticatedResult, WalletError> {
            unimplemented!()
        }
        async fn get_height(
            &self,
            _originator: Option<&str>,
        ) -> Result<GetHeightResult, WalletError> {
            unimplemented!()
        }
        async fn get_header_for_height(
            &self,
            _args: GetHeaderArgs,
            _originator: Option<&str>,
        ) -> Result<GetHeaderResult, WalletError> {
            unimplemented!()
        }
        async fn get_network(
            &self,
            _originator: Option<&str>,
        ) -> Result<GetNetworkResult, WalletError> {
            unimplemented!()
        }
        async fn get_version(
            &self,
            _originator: Option<&str>,
        ) -> Result<GetVersionResult, WalletError> {
            unimplemented!()
        }
    }

    /// Helper: create a minimal `AuthMessage` with given `your_nonce`.
    fn make_message(your_nonce: Option<&str>) -> AuthMessage {
        AuthMessage {
            version: "0.1".to_string(),
            message_type: MessageType::General,
            identity_key: "test-key".to_string(),
            nonce: Some("my-nonce".to_string()),
            your_nonce: your_nonce.map(ToString::to_string),
            initial_nonce: None,
            certificates: None,
            requested_certificates: None,
            payload: None,
            signature: None,
        }
    }

    #[tokio::test]
    async fn test_transport_send_subscribe() {
        let transport = AxumTransport::new();
        let mut rx = transport.subscribe();

        let msg = make_message(None);
        transport.feed_incoming(msg.clone()).await.unwrap();

        let received = rx.recv().await.unwrap();
        assert_eq!(received.identity_key, "test-key");
    }

    #[tokio::test]
    #[allow(deprecated)]
    async fn test_oneshot_correlation() {
        let transport = AxumTransport::new();
        let oneshot_rx = transport.register_pending("nonce1".to_string()).await;

        let msg = make_message(Some("nonce1"));
        transport.send(msg).await.unwrap();

        let received = oneshot_rx.await.unwrap();
        assert_eq!(received.your_nonce.as_deref(), Some("nonce1"));
    }

    #[tokio::test]
    async fn test_send_no_pending() {
        let transport = AxumTransport::new();
        let msg = make_message(Some("unknown-nonce"));
        let result = transport.send(msg).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_subscribe_twice_does_not_panic_and_returns_closed_receiver() {
        let transport = AxumTransport::new();
        let _rx1 = transport.subscribe();
        let mut rx2 = transport.subscribe();
        assert!(
            rx2.recv().await.is_none(),
            "second subscribe() must return a closed receiver instead of panicking"
        );
    }

    #[tokio::test]
    async fn test_peer_shared_state() {
        let transport = Arc::new(AxumTransport::new());
        let peer = Peer::new(MockWallet, transport.clone());
        let shared_peer = Arc::new(peer);

        let peer_clone = shared_peer.clone();
        let handle = tokio::spawn(async move {
            let _ = peer_clone.session_by_identifier("none").await;
            true
        });

        assert!(handle.await.unwrap());
    }

    #[tokio::test]
    #[allow(deprecated)]
    async fn test_register_pending_times_out_after_duration() {
        let transport = AxumTransport::with_timeout(Duration::from_millis(100));
        let rx = transport.register_pending("lost-nonce".to_string()).await;

        let result = tokio::time::timeout(Duration::from_millis(500), rx).await;
        let rx_result = result.expect("inner rx did not resolve before outer timeout");
        assert!(
            rx_result.is_err(),
            "expected RecvError after timeout fired, got {rx_result:?}"
        );
        assert_eq!(transport.pending_len(), 0);
    }

    #[tokio::test]
    #[allow(deprecated)]
    async fn test_timeout_is_aborted_on_successful_send() {
        let transport = AxumTransport::with_timeout(Duration::from_millis(500));
        let rx = transport.register_pending("nonce-ok".to_string()).await;

        let msg = make_message(Some("nonce-ok"));
        transport.send(msg).await.unwrap();

        let received = rx.await.expect("expected message, not timeout");
        assert_eq!(received.your_nonce.as_deref(), Some("nonce-ok"));

        tokio::time::sleep(Duration::from_millis(600)).await;
        assert_eq!(transport.pending_len(), 0);
    }

    #[tokio::test]
    #[allow(deprecated)]
    async fn test_reregister_cancels_old_timeout() {
        let transport = AxumTransport::with_timeout(Duration::from_secs(10));
        let rx_old = transport.register_pending("dup-key".to_string()).await;
        let rx_new = transport.register_pending("dup-key".to_string()).await;

        let old_result = tokio::time::timeout(Duration::from_millis(200), rx_old)
            .await
            .expect("old rx should resolve immediately after re-registration");
        assert!(
            old_result.is_err(),
            "old rx should see RecvError after re-registration"
        );

        let msg = make_message(Some("dup-key"));
        transport.send(msg).await.unwrap();
        let received = rx_new.await.expect("new rx should receive the message");
        assert_eq!(received.your_nonce.as_deref(), Some("dup-key"));

        let short = AxumTransport::with_timeout(Duration::from_millis(100));
        let _rx_first = short.register_pending("k".to_string()).await;
        let rx_second = short.register_pending("k".to_string()).await;

        tokio::time::sleep(Duration::from_millis(300)).await;

        let second_result = tokio::time::timeout(Duration::from_millis(50), rx_second)
            .await
            .expect("second rx should have resolved via timeout");
        assert!(second_result.is_err());
        assert_eq!(short.pending_len(), 0);
    }

    #[tokio::test]
    async fn test_try_register_pending_enforces_capacity_and_raii_cleanup() {
        let transport = AxumTransport::with_limits(Duration::from_secs(5), 2);
        let guard1 = transport.try_register_pending("k1".to_string()).unwrap();
        let guard2 = transport.try_register_pending("k2".to_string()).unwrap();
        assert_eq!(transport.pending_len(), 2);

        // Third distinct key must be rejected with CapacityExceeded (503).
        let err = transport
            .try_register_pending("k3".to_string())
            .expect_err("must reject when pending cap reached");
        assert!(matches!(err, AuthMiddlewareError::CapacityExceeded));

        // Dropping guard1 frees capacity synchronously without ABA issues.
        drop(guard1);
        assert_eq!(transport.pending_len(), 1);
        let guard3 = transport.try_register_pending("k3".to_string()).unwrap();
        assert_eq!(transport.pending_len(), 2);

        // Duplicate in-flight key must be rejected with 400 MalformedRequest
        // WITHOUT disturbing caller #1's active registration.
        let dup_err = transport
            .try_register_pending("k2".to_string())
            .expect_err("must reject duplicate in-flight nonce");
        assert!(matches!(dup_err, AuthMiddlewareError::MalformedRequest(_)));
        assert_eq!(transport.pending_len(), 2);

        // Deliver to guard2, re-register k2 before dropping guard2, and verify
        // dropping the older guard2 does NOT remove the newer k2 registration (ABA safety).
        transport.send(make_message(Some("k2"))).await.unwrap();
        let guard2_new = transport.try_register_pending("k2".to_string()).unwrap();
        let received1 = guard2.recv_with_timeout().await.unwrap();
        assert_eq!(received1.your_nonce.as_deref(), Some("k2"));
        assert_eq!(transport.pending_len(), 2);

        transport.send(make_message(Some("k2"))).await.unwrap();
        let received2 = guard2_new.recv_with_timeout().await.unwrap();
        assert_eq!(received2.your_nonce.as_deref(), Some("k2"));

        drop(guard3);
        assert_eq!(transport.pending_len(), 0);
    }

    #[tokio::test]
    async fn test_default_timeout_is_30s() {
        let transport = AxumTransport::new();
        assert_eq!(transport.pending_timeout(), Duration::from_secs(30));
        assert_eq!(transport.max_pending(), DEFAULT_MAX_PENDING_HANDSHAKES);

        let default_transport = AxumTransport::default();
        assert_eq!(default_transport.pending_timeout(), Duration::from_secs(30));
        assert_eq!(DEFAULT_PENDING_TIMEOUT, Duration::from_secs(30));
    }

    #[tokio::test]
    async fn test_send_no_nonce_returns_error() {
        let transport = AxumTransport::new();
        let msg = AuthMessage {
            version: "0.1".to_string(),
            message_type: MessageType::General,
            identity_key: "test".to_string(),
            nonce: None,
            your_nonce: None,
            initial_nonce: None,
            certificates: None,
            requested_certificates: None,
            payload: None,
            signature: None,
        };
        let result = transport.send(msg).await;
        assert!(result.is_err());
    }

    #[test]
    fn pending_map_compacts_after_burst_churn() {
        let transport = AxumTransport::with_limits(Duration::from_secs(30), 8_192);
        let mut regs = Vec::with_capacity(5_000);
        for i in 0..5_000 {
            regs.push(
                transport
                    .try_register_pending(format!("burst-{i}"))
                    .expect("register within cap"),
            );
        }
        assert_eq!(transport.pending_len(), 5_000);
        assert!(transport.pending_capacity() >= 5_000);

        drop(regs);
        assert_eq!(transport.pending_len(), 0);
        assert!(
            transport.pending_capacity() <= 256,
            "pending map must shrink after burst; got capacity {}",
            transport.pending_capacity()
        );
    }

    #[tokio::test]
    #[allow(deprecated)]
    async fn legacy_register_pending_reclaims_dropped_receivers_promptly_without_30s_leak() {
        let transport = AxumTransport::with_limits(Duration::from_secs(30), 1_024);
        let mut rxs = Vec::with_capacity(200);
        for i in 0..200 {
            rxs.push(transport.register_pending(format!("legacy-drop-{i}")).await);
        }
        assert_eq!(transport.pending_len(), 200);
        drop(rxs);

        // The shared sweeper wakes every <=50ms and removes closed senders
        // without waiting for the 30-second timeout or spawning 200 timers.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        while transport.pending_len() > 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            transport.pending_len(),
            0,
            "dropped legacy receivers must be reclaimed promptly"
        );
        assert!(
            transport.pending_capacity() <= 256,
            "pending map must shrink after legacy sweep; got capacity {}",
            transport.pending_capacity()
        );
    }
}
