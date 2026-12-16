//! Common Liveness requests with one outstanding operation and bounded replies.
//! Each profile keeps its own encodings, validation and response capacity.
use super::{
    Driver,
    control::{Body, ProfileTag},
};
use std::{collections::VecDeque, io};

struct Active<B, T> {
    id: u32,
    expected: T,
    body: B,
    deadline: u64,
    submitted: bool,
}

pub(super) struct Exchange<B, T, const LIMIT: usize> {
    tag: ProfileTag,
    active: Option<Active<B, T>>,
    replies: VecDeque<(B, u64)>,
}

impl<B: AsRef<[u8]>, T, const LIMIT: usize> Exchange<B, T, LIMIT> {
    pub(super) fn new(tag: ProfileTag) -> Self {
        Self {
            tag,
            active: None,
            replies: VecDeque::with_capacity(LIMIT),
        }
    }

    pub(super) fn idle(&self) -> bool {
        self.active.is_none()
    }

    pub(super) fn start(&mut self, id: u32, expected: T, body: B, deadline: u64) -> io::Result<()> {
        if self.active.is_some() {
            return Err(super::protocol("profile request already active"));
        }
        self.active = Some(Active {
            id,
            expected,
            body,
            deadline,
            submitted: false,
        });
        Ok(())
    }

    pub(super) fn finish(&mut self) {
        self.active = None;
    }

    pub(super) fn expired_request(&self, now: u64) -> Option<(&T, u64, bool)> {
        self.active
            .as_ref()
            .filter(|a| now >= a.deadline)
            .map(|a| (&a.expected, a.deadline, a.submitted))
    }

    pub(super) fn expired(&self, now: u64) -> bool {
        self.expired_request(now).is_some()
    }

    pub(super) fn expected(&self, now: u64, id: u32) -> Option<&T> {
        self.active
            .as_ref()
            .filter(|a| a.submitted && now < a.deadline && a.id == id)
            .map(|a| &a.expected)
    }

    pub(super) fn wake_at(&self) -> Option<u64> {
        self.active
            .as_ref()
            .map(|a| a.deadline)
            .into_iter()
            .chain(self.replies.front().map(|(_, at)| *at))
            .min()
    }

    pub(super) fn can_reply(&self) -> bool {
        self.replies.len() < LIMIT
    }

    pub(super) fn reply(&mut self, body: B, deadline: u64) {
        if self.can_reply() {
            self.replies.push_back((body, deadline));
        }
    }

    pub(super) fn drive(&mut self, driver: &mut Driver, now: u64) -> io::Result<()> {
        self.drive_with_custody(driver, now, |_, deadline| deadline)
    }

    // A protocol with a verification phase can reserve reliable stream
    // custody through its final deadline at the time of first submission.
    pub(super) fn drive_with_custody(
        &mut self,
        driver: &mut Driver,
        now: u64,
        custody: impl Fn(&B, u64) -> u64,
    ) -> io::Result<()> {
        let mut submit = |body: &B, deadline: u64| -> io::Result<bool> {
            Ok(driver
                .submit(
                    now,
                    driver.records.control_scope(),
                    Body::ProfileControl {
                        tag: self.tag,
                        bytes: body.as_ref(),
                    },
                    custody(body, deadline).min(driver.lease),
                    true,
                )?
                .is_some())
        };
        if let Some(active) = &mut self.active
            && !active.submitted
        {
            active.submitted = submit(&active.body, active.deadline)?;
        }
        while let Some((body, deadline)) = self.replies.front() {
            if now < *deadline && !submit(body, *deadline)? {
                break;
            }
            self.replies.pop_front();
        }
        Ok(())
    }
}
