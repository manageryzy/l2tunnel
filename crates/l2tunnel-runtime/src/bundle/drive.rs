//! Allow a producer to poll a writable worker during admission. Only the
//! redundant synchronous wake from the publish operation is suppressed.
//! Concurrent and asynchronous wakes still reach the worker's own task.
use super::*;
use std::{cell::Cell, sync::Weak, task::Wake};
type Task<T> = Pin<Box<dyn Future<Output = T> + Send>>;

thread_local! {
    static IMMEDIATE: Cell<*const Forward> = const {Cell::new(std::ptr::null())};
}
struct Forward(Waker);
impl Wake for Forward {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        if !IMMEDIATE
            .try_with(|id| id.get() == Arc::as_ptr(self))
            .unwrap_or(false)
        {
            self.0.wake_by_ref();
        }
    }
}
struct Restore(*const Forward);
impl Drop for Restore {
    fn drop(&mut self) {
        IMMEDIATE.with(|id| id.set(self.0));
    }
}
struct Driver<T> {
    task: Task<T>,
    owner: Option<Arc<Forward>>,
    done: Option<std::thread::Result<T>>,
}
#[derive(Clone)]
pub(super) struct Assist<T>(Weak<Mutex<Driver<T>>>);

pub(super) fn driven<T: Send + 'static>(
    task: impl Future<Output = T> + Send + 'static,
) -> (impl Future<Output = T> + Send, Assist<T>) {
    let driver = Arc::new(Mutex::new(Driver {
        task: Box::pin(task),
        owner: None,
        done: None,
    }));
    let assist = Assist(Arc::downgrade(&driver));
    let owner = std::future::poll_fn(move |cx| {
        let mut d = driver.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(output) = d.done.take() {
            drop(d);
            return match output {
                Ok(value) => Poll::Ready(value),
                Err(payload) => std::panic::resume_unwind(payload),
            };
        }
        let owner = d
            .owner
            .take()
            .filter(|w| w.0.will_wake(cx.waker()))
            .unwrap_or_else(|| Arc::new(Forward(cx.waker().clone())));
        let waker = Waker::from(owner.clone());
        let result = d.task.as_mut().poll(&mut Context::from_waker(&waker));
        if result.is_pending() {
            d.owner = Some(owner);
        }
        result
    });
    (owner, assist)
}

impl<T> Assist<T> {
    pub(super) fn poll_once(&self) {
        self.publish(|| ());
    }
    /// Publish with a nonblocking send. The worker's mutex remains held until
    /// the inline poll has replaced the wake (or the owner is notified).
    pub(super) fn publish<R>(&self, send: impl FnOnce() -> R) -> R {
        let Some(driver) = self.0.upgrade() else {
            return send();
        };
        let Ok(mut d) = driver.try_lock() else {
            return send();
        };
        let Some(owner) = d.owner.take() else {
            drop(d);
            return send();
        };
        let publication = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = Restore(IMMEDIATE.with(|id| id.replace(Arc::as_ptr(&owner))));
            send()
        }));
        let result = match publication {
            Ok(result) => result,
            Err(payload) => {
                // Publication may already have consumed the channel's wake.
                // Return the worker intact, then propagate the producer error
                // on the producer's task, outside the lock.
                d.owner = Some(owner.clone());
                drop(d);
                owner.0.wake_by_ref();
                std::panic::resume_unwind(payload);
            }
        };
        let waker = Waker::from(owner.clone());
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            d.task.as_mut().poll(&mut Context::from_waker(&waker))
        }));
        d.done = match outcome {
            Ok(Poll::Pending) => {
                d.owner = Some(owner);
                return result;
            }
            Ok(Poll::Ready(value)) => Some(Ok(value)),
            Err(payload) => Some(Err(payload)),
        };
        drop(d);
        owner.0.wake_by_ref();
        result
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    struct Notifications(AtomicUsize);
    impl Wake for Notifications {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
    impl Notifications {
        fn count(&self) -> usize {
            self.0.load(Ordering::Relaxed)
        }
    }

    #[test]
    fn only_the_immediate_send_wake_is_replaced_by_a_poll() {
        let (tx, mut rx) = mpsc::channel(1);
        let (owner, assist) = driven(async move {
            let value = rx.recv().await;
            let mut first = true;
            std::future::poll_fn(move |cx| {
                if std::mem::take(&mut first) {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                } else {
                    Poll::Ready(value)
                }
            })
            .await
        });
        let mut owner = Box::pin(owner);
        let signals = Arc::new(Notifications::default());
        let waker = Waker::from(signals.clone());
        let mut cx = Context::from_waker(&waker);
        assert!(owner.as_mut().poll(&mut cx).is_pending());
        assist.publish(|| {
            assert!(tx.try_send(7).is_ok());
            assert_eq!(signals.count(), 0);
        });
        assert_eq!(signals.count(), 1, "the worker self-wake must escape");
        assert_eq!(owner.as_mut().poll(&mut cx), Poll::Ready(Some(7)));
    }

    #[test]
    fn suppression_is_local_to_one_worker_and_thread() -> Result<(), std::sync::mpsc::TryRecvError>
    {
        let (tx, rx) = std::sync::mpsc::channel();
        let (owner, assist) = driven(std::future::poll_fn(move |cx| {
            let _ = tx.send(cx.waker().clone());
            Poll::<()>::Pending
        }));
        let mut owner = Box::pin(owner);
        let signals = Arc::new(Notifications::default());
        let waker = Waker::from(signals.clone());
        let mut cx = Context::from_waker(&waker);
        assert!(owner.as_mut().poll(&mut cx).is_pending());
        let worker = rx.try_recv()?;
        let sibling = Waker::from(Arc::new(Forward(waker.clone())));
        assist.publish(|| {
            worker.wake_by_ref();
            assert_eq!(signals.count(), 0);
            sibling.wake_by_ref();
            assert_eq!(signals.count(), 1);
            std::thread::scope(|scope| {
                scope.spawn(|| worker.wake_by_ref());
            });
            assert_eq!(signals.count(), 2);
        });
        worker.wake();
        assert_eq!(signals.count(), 3);
        Ok(())
    }

    #[test]
    fn unwinding_publisher_restores_and_notifies_the_pending_worker() {
        let (tx, mut rx) = mpsc::channel(1);
        let (owner, assist) = driven(async move { rx.recv().await });
        let mut owner = Box::pin(owner);
        let signals = Arc::new(Notifications::default());
        let waker = Waker::from(signals.clone());
        let mut cx = Context::from_waker(&waker);
        assert!(owner.as_mut().poll(&mut cx).is_pending());
        let failure = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            assist.publish(|| {
                assert!(tx.try_send(17).is_ok());
                assert_eq!(signals.count(), 0);
                std::panic::resume_unwind(Box::new(42u32));
            });
        }));
        assert_eq!(
            failure
                .err()
                .and_then(|v| v.downcast::<u32>().ok())
                .as_deref(),
            Some(&42)
        );
        assert!(IMMEDIATE.with(|id| id.get().is_null()));
        assert_eq!(signals.count(), 1);
        // A fresh assisted poll must still be possible before the owner runs.
        assist.poll_once();
        assert_eq!(signals.count(), 2);
        assert_eq!(owner.as_mut().poll(&mut cx), Poll::Ready(Some(17)));
    }

    #[test]
    fn cancelling_a_pending_owner_releases_the_receiver_and_keeps_send_errors() {
        let (tx, mut rx) = mpsc::channel(1);
        let (owner, assist) = driven(async move { rx.recv().await });
        let mut owner = Box::pin(owner);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(owner.as_mut().poll(&mut cx).is_pending());
        drop(owner);
        assert!(matches!(
            assist.publish(|| tx.try_send(9)),
            Err(mpsc::error::TrySendError::Closed(9))
        ));
    }

    #[test]
    fn assistance_never_polls_after_completion_or_drop() {
        for assist_first in [false, true] {
            let mut calls = 0;
            let (owner, assist) = driven(std::future::poll_fn(move |_| {
                calls += 1;
                match calls {
                    1 => Poll::Pending,
                    2 => Poll::Ready(7),
                    _ => unreachable!(),
                }
            }));
            let mut owner = Box::pin(owner);
            let mut cx = Context::from_waker(Waker::noop());
            assist.poll_once();
            assert_eq!(owner.as_mut().poll(&mut cx), Poll::Pending);
            if assist_first {
                assist.poll_once();
                assist.poll_once();
            }
            assert_eq!(owner.as_mut().poll(&mut cx), Poll::Ready(7));
            assist.poll_once();
            drop(owner);
            assist.poll_once();
        }
    }

    #[test]
    fn failing_writer_is_reaped_by_its_owner() {
        let mut started = false;
        let (owner, assist) = driven(std::future::poll_fn(move |_| {
            assert!(!started, "injected failure on second poll");
            started = true;
            Poll::<()>::Pending
        }));
        let mut owner = Box::pin(owner);
        let signals = Arc::new(Notifications::default());
        let waker = Waker::from(signals.clone());
        let mut cx = Context::from_waker(&waker);
        assert!(owner.as_mut().poll(&mut cx).is_pending());
        assist.poll_once();
        assist.poll_once();
        assert_eq!(signals.count(), 1);
        let failure = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            owner.as_mut().poll(&mut cx)
        }));
        assert!(failure.is_err());
    }
}
