//! The diagnostic report. It accepts only structured events and typed errors, so names,
//! addresses, keys and raw engine lines cannot get into it.
use bydlo_core::redaction::Event;
use std::{
    collections::VecDeque,
    fmt::{Debug, Write},
};
use tokio::sync::broadcast::{Receiver, error::TryRecvError};

pub(crate) const LIMIT: usize = 32;

#[derive(Debug)]
pub struct Diagnostics<E = crate::engines::Error> {
    events: VecDeque<Event>,
    last_failure: Option<E>,
}

impl<E> Default for Diagnostics<E> {
    fn default() -> Self {
        Self {
            events: VecDeque::new(),
            last_failure: None,
        }
    }
}

impl<E: Debug> Diagnostics<E> {
    pub(crate) fn push(&mut self, event: Event) {
        if self.events.len() == LIMIT {
            self.events.pop_front();
        }
        self.events.push_back(event);
    }

    pub(crate) fn receive(&mut self, events: &mut Receiver<Event>) {
        // Bound work per UI tick even when an engine is flooding its log channel.
        for _ in 0..=128 {
            match events.try_recv() {
                Ok(event) => self.push(event),
                Err(TryRecvError::Lagged(_)) => continue,
                Err(TryRecvError::Empty | TryRecvError::Closed) => break,
            }
        }
    }

    pub fn failure(&mut self, error: E) {
        self.last_failure = Some(error);
    }

    /// `versions` adds the lines that only one platform has.
    pub(crate) fn text(
        &self,
        device: bool,
        mock: bool,
        safe_dev: bool,
        versions: impl FnOnce(&mut String),
    ) -> String {
        let mode = if device { "tun" } else { "proxy" };
        let mut text = format!(
            "BYDLO {}\nos={} arch={}\nmode={mode} mock={mock} safe_dev={safe_dev}\n",
            crate::VERSION,
            std::env::consts::OS,
            std::env::consts::ARCH
        );
        versions(&mut text);
        let _ = writeln!(text, "last_error={:?}", self.last_failure);
        text.push_str("events:");
        for event in &self.events {
            let _ = write!(text, " {event:?}");
        }
        text
    }
}
