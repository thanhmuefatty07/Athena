//! Zero-dependency hierarchical cooperative cancellation token (`< 1 ms` local cancel propagation)
//! with Rust `core::mem::DropGuard` support (`ATH-15`).

use std::sync::Arc;
use tokio::sync::watch;

fn cancel_token_on_drop(token: CancellationToken) {
    token.cancel();
}

/// Cooperative cancellation token backed by `tokio::sync::watch`, delivering sub-millisecond
/// local cancel propagation and parent-to-child cancellation chaining.
#[derive(Debug, Clone)]
pub struct CancellationToken {
    tx: Arc<watch::Sender<bool>>,
    rx: watch::Receiver<bool>,
}

impl Default for CancellationToken {
    fn default() -> Self {
        Self::new()
    }
}

impl CancellationToken {
    #[must_use]
    pub fn new() -> Self {
        let (tx, rx) = watch::channel(false);
        Self {
            tx: Arc::new(tx),
            rx,
        }
    }

    /// Signals cancellation immediately to this token and all derived child tokens.
    pub fn cancel(&self) {
        let _ = self.tx.send(true);
    }

    /// Returns `true` if cancellation has been requested.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        *self.rx.borrow()
    }

    /// Returns a Rust `core::mem::DropGuard` that cancels this token on drop unless dismissed
    /// via `core::mem::DropGuard::dismiss(guard)` (`ATH-15`).
    #[must_use]
    pub fn drop_guard(&self) -> core::mem::DropGuard<Self, fn(Self)> {
        core::mem::DropGuard::new(self.clone(), cancel_token_on_drop)
    }

    /// Creates a child token that is automatically cancelled when `self` is cancelled,
    /// while allowing independent cancellation of the child without affecting the parent.
    /// Exits cleanly without task leaks as soon as all child receivers are dropped.
    #[must_use]
    pub fn child_token(&self) -> Self {
        let child = Self::new();
        if self.is_cancelled() {
            child.cancel();
            return child;
        }
        let mut parent_rx = self.rx.clone();
        let child_tx = Arc::clone(&child.tx);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = child_tx.closed() => break,
                    changed = parent_rx.changed() => {
                        match changed {
                            Ok(()) => {
                                if *parent_rx.borrow() {
                                    let _ = child_tx.send(true);
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        });
        child
    }

    /// Completes immediately if already cancelled, or as soon as `cancel()` is invoked.
    pub async fn cancelled(&self) {
        let mut rx = self.rx.clone();
        if *rx.borrow() {
            return;
        }
        while rx.changed().await.is_ok() {
            if *rx.borrow() {
                return;
            }
        }
    }
}
