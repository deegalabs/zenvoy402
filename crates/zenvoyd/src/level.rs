//! A level-triggered flag (ADR-0030, shutdown): set once, never cleared, and visible to
//! anyone who looks after it was set. A bare `Notify` is edge-triggered and a waiter that
//! arrives late would miss it; this one checks the level after registering, so it cannot.

use std::sync::atomic::{AtomicBool, Ordering};

use tokio::sync::Notify;

#[derive(Default)]
pub struct Level {
    set: AtomicBool,
    notify: Notify,
}

impl Level {
    pub fn set(&self) {
        self.set.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    pub fn is_set(&self) -> bool {
        self.set.load(Ordering::SeqCst)
    }

    /// Resolves at once if the flag is already set, otherwise when it is set.
    pub async fn wait(&self) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_set() {
                return;
            }
            notified.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn a_waiter_arriving_after_the_flag_was_set_still_sees_it() {
        let level = Level::default();
        level.set();
        tokio::time::timeout(Duration::from_millis(200), level.wait())
            .await
            .expect("level-triggered");
    }

    #[tokio::test]
    async fn a_waiter_before_the_flag_wakes_when_it_is_set() {
        let level = std::sync::Arc::new(Level::default());
        let w = tokio::spawn({
            let level = level.clone();
            async move { level.wait().await }
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!w.is_finished());
        level.set();
        tokio::time::timeout(Duration::from_millis(500), w)
            .await
            .expect("woken")
            .expect("task");
    }
}
