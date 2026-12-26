//! Timers that follow the state while the window is on the screen (#930). Behind another
//! window each of them runs once more and stops, unless it reports unfinished work.
use std::{
    cell::RefCell,
    rc::{Rc, Weak},
    sync::atomic::{AtomicBool, Ordering::Relaxed},
    time::Duration,
};

// Android reports the first visible window, see `MainActivity.onResume`.
static VISIBLE: AtomicBool = AtomicBool::new(cfg!(not(target_os = "android")));

const RARELY: Duration = Duration::from_secs(60);

thread_local! {
    /// Of the window of this thread.
    static POLLS: RefCell<Vec<Weak<Poll>>> = const { RefCell::new(Vec::new()) };
}

/// What a hidden window still needs. A visible one always polls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Hidden {
    Stop,
    /// Unfinished work: keep the interval.
    Continue,
    /// At most once a minute.
    Rarely,
}

type Tick = Box<dyn FnMut(bool) -> Hidden>;

struct Poll {
    timer: slint::Timer,
    interval: Duration,
    tick: RefCell<Tick>,
}

/// Keep it as long as the window.
pub(crate) struct Polling(#[allow(dead_code)] Rc<Poll>);

/// `tick` learns whether the window is visible.
pub(crate) fn start(interval: Duration, tick: impl FnMut(bool) -> Hidden + 'static) -> Polling {
    let poll = Rc::new(Poll {
        timer: slint::Timer::default(),
        interval,
        tick: RefCell::new(Box::new(tick)),
    });
    let weak = Rc::downgrade(&poll);
    poll.timer
        .start(slint::TimerMode::Repeated, interval, move || {
            if let Some(poll) = weak.upgrade() {
                poll.run();
            }
        });
    POLLS.with_borrow_mut(|polls| {
        polls.retain(|poll| poll.strong_count() > 0);
        polls.push(Rc::downgrade(&poll));
    });
    Polling(poll)
}

impl Poll {
    fn run(&self) {
        let Ok(mut tick) = self.tick.try_borrow_mut() else {
            return;
        };
        let visible = VISIBLE.load(Relaxed);
        let interval = match tick(visible) {
            Hidden::Rarely if !visible => RARELY,
            Hidden::Stop if !visible => return self.timer.stop(),
            _ => self.interval,
        };
        if self.timer.interval() != interval {
            self.timer.set_interval(interval);
        }
        if !self.timer.running() {
            self.timer.restart();
        }
    }
}

/// Any thread. A window that opens later reads the flag itself.
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub(crate) fn set_visible(visible: bool) {
    VISIBLE.store(visible, Relaxed);
    if visible {
        let _ = slint::invoke_from_event_loop(refresh);
    }
}

/// Show the current state at once and poll again.
fn refresh() {
    let polls = POLLS.with_borrow(|polls| polls.clone());
    for poll in polls.iter().filter_map(Weak::upgrade) {
        poll.run();
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::cell::Cell;

    // Called from the crate's only Slint test. Time is mocked.
    pub(crate) fn a_hidden_window_stops_polling() {
        let counts: Rc<[Cell<u32>; 3]> = Rc::default();
        let busy = Rc::new(Cell::new(true));
        let start = |index: usize, hidden: fn(bool) -> Hidden| {
            let (counts, busy) = (counts.clone(), busy.clone());
            start(Duration::from_millis(500), move |_| {
                counts[index].set(counts[index].get() + 1);
                hidden(busy.get())
            })
        };
        let polls = [
            start(0, |_| Hidden::Stop),
            start(1, |busy| if busy { Hidden::Continue } else { Hidden::Stop }),
            start(2, |_| Hidden::Rarely),
        ];
        let after = |seconds: u64| {
            for _ in 0..seconds * 2 {
                i_slint_backend_testing::mock_elapsed_time(Duration::from_millis(500));
            }
            [0, 1, 2].map(|index| counts[index].take())
        };
        assert_eq!(after(2), [4, 4, 4]);
        VISIBLE.store(false, Relaxed);
        assert_eq!(after(2), [1, 4, 1]);
        busy.set(false);
        assert_eq!(after(118), [0, 1, 1]);
        assert_eq!(after(60), [0, 0, 1]);
        // The state is fresh at once, and all of them poll again.
        VISIBLE.store(true, Relaxed);
        refresh();
        assert_eq!(after(0), [1, 1, 1]);
        assert_eq!(after(2), [4, 4, 4]);
        drop(polls);
        assert_eq!(after(2), [0, 0, 0]);
    }
}
