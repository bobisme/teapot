//! The allocator's arithmetic.
//!
//! Units in hand (drawn, or carried over from an earlier engine), what the
//! ledger has left under the total loaded at start, and the size of the
//! next block. Pure; the allocator holds it under a
//! mutex and never across a spend.
//!
//! Owner: bn-ppz.

use super::{COUNTER, RequestsStatus};

/// The largest block drawn at once.
pub const BLOCK: u64 = 100;

/// The size of the next block.
///
/// For a requester `short` units with `drawable` left in the ledger:
/// [`BLOCK`], but never more than a tenth of `drawable` (at least 1), never
/// less than `short`, and never more than `drawable`.
#[must_use]
pub const fn block_size(short: u64, drawable: u64) -> u64 {
    let tenth = drawable / 10;
    let tenth = if tenth == 0 { 1 } else { tenth };
    let base = if BLOCK < tenth { BLOCK } else { tenth };
    let size = if short > base { short } else { base };
    if size < drawable { size } else { drawable }
}

/// What a fill does next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Plan {
    /// Nothing more is needed.
    Take,
    /// Draw a block of this many units.
    Draw(u64),
    /// Not enough is left: refuse, spending nothing.
    Short,
}

/// The allocator's counts (module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Book {
    total_at_start: u64,
    total: u64,
    /// The total in the pass on disk at the last spend, when it differed.
    disk_total: Option<u64>,
    spent: Option<u64>,
    in_hand: u64,
    drawn: u64,
    blocks: u64,
    handed: u64,
    /// Units earlier engines of this project drew for this pass and never
    /// used, as they recorded when they stopped (`super::stranded`), that
    /// this engine did not take into hand: in the ledger's tally, so not
    /// left, but no request used them either. Normally 0 (bn-isq4).
    stranded: u64,
    /// Units this engine started with in hand: taken over from the note an
    /// earlier engine of this project left ([`Book::carry`], bn-isq4).
    carried: u64,
}

impl Book {
    /// A book for a ceiling of `total`, with `spent` already in the ledger
    /// (`None`: the ledger could not be read; the first spend tells).
    #[must_use]
    pub const fn new(total: u64, spent: Option<u64>) -> Self {
        Self {
            total_at_start: total,
            total,
            disk_total: None,
            spent,
            in_hand: 0,
            drawn: 0,
            blocks: 0,
            handed: 0,
            stranded: 0,
            carried: 0,
        }
    }

    /// Whether the ledger's tally is known (read at start, or from a spend).
    #[must_use]
    pub const fn ledger_known(&self) -> bool {
        self.spent.is_some()
    }

    /// Puts in hand `n` units an earlier engine of this project drew for
    /// this pass and never used, once the note no longer holds them
    /// (`super::stranded::take`, bn-isq4). The ledger already counts them,
    /// so no more than its tally is taken, and no more than the total in
    /// force still allows over the units used; whatever is beyond that
    /// stays unused (not usable, noted again at stop). Returns the units
    /// put in hand. Nothing while the ledger is unknown: the caller does
    /// not take the note then.
    pub fn carry(&mut self, n: u64) -> u64 {
        let Some(ledger) = self.spent else {
            return 0;
        };
        let n = n.min(ledger.saturating_sub(self.in_hand + self.stranded));
        let used = ledger - self.in_hand - self.stranded - n;
        let carried = n.min(self.total.saturating_sub(used + self.in_hand));
        self.in_hand += carried;
        self.carried += carried;
        self.stranded += n - carried;
        carried
    }

    /// Units this engine started with in hand (bn-isq4).
    #[must_use]
    pub const fn carried(&self) -> u64 {
        self.carried
    }

    /// Records that `n` units of the ledger's tally were drawn by earlier
    /// engines and never used (`super::stranded`); never more than the
    /// tally holds.
    pub fn set_stranded(&mut self, n: u64) {
        self.stranded = self.spent.map_or(0, |spent| n.min(spent));
    }

    /// Units of the ledger's tally that no request used: drawn by earlier
    /// engines and never used.
    #[must_use]
    pub const fn stranded(&self) -> u64 {
        self.stranded
    }

    /// Units used: the ledger's tally less the units in hand and those
    /// earlier engines drew and never used. That is every request this
    /// engine and earlier ones sent, plus anything spent on the ledger
    /// outside teapot. `None` while the ledger is unknown.
    #[must_use]
    pub const fn used(&self) -> Option<u64> {
        match self.spent {
            Some(spent) => Some(spent.saturating_sub(self.in_hand + self.stranded)),
            None => None,
        }
    }

    /// What the ledger has left to draw under the total in force (0 while
    /// the ledger is unknown).
    const fn drawable(&self) -> u64 {
        match self.spent {
            Some(spent) => self.total.saturating_sub(spent),
            None => 0,
        }
    }

    /// Units teapot can still send: in hand plus what is left to draw;
    /// `None` while the ledger is unknown.
    #[must_use]
    pub const fn left(&self) -> Option<u64> {
        match self.spent {
            Some(_) => Some(self.in_hand + self.drawable()),
            None => None,
        }
    }

    /// Units in hand.
    #[must_use]
    pub const fn in_hand(&self) -> u64 {
        self.in_hand
    }

    /// Units drawn from hallpass by this book (not those carried).
    #[must_use]
    pub const fn drawn(&self) -> u64 {
        self.drawn
    }

    /// Units handed out and not given back.
    #[must_use]
    pub const fn handed(&self) -> u64 {
        self.handed
    }

    /// Block spends recorded.
    #[must_use]
    pub const fn blocks(&self) -> u64 {
        self.blocks
    }

    /// The fast path: hands out `n` units from those in hand, or nothing.
    pub const fn take(&mut self, n: u64) -> bool {
        if self.in_hand < n {
            return false;
        }
        self.in_hand -= n;
        self.handed += n;
        true
    }

    /// Takes up to `need` units from those in hand for a fill in progress
    /// (handed out by [`Book::hand_out`], or returned by [`Book::unclaim`]).
    pub fn claim(&mut self, need: u64) -> u64 {
        let got = self.in_hand.min(need);
        self.in_hand -= got;
        got
    }

    /// Returns units a failed fill had claimed.
    pub const fn unclaim(&mut self, n: u64) {
        self.in_hand += n;
    }

    /// Counts `n` claimed units as handed out.
    pub const fn hand_out(&mut self, n: u64) {
        self.handed += n;
    }

    /// Takes back `n` handed-out units nobody used.
    pub fn give_back(&mut self, n: u64) {
        let n = n.min(self.handed);
        self.handed -= n;
        self.in_hand += n;
    }

    /// What to do for a fill still `short` units after claiming.
    #[must_use]
    pub const fn plan(&self, short: u64) -> Plan {
        if short == 0 {
            return Plan::Take;
        }
        if self.spent.is_none() {
            // Unknown ledger: ask hallpass, which decides with the truth.
            return Plan::Draw(block_size(short, self.total));
        }
        let drawable = self.drawable();
        if short > drawable {
            Plan::Short
        } else {
            Plan::Draw(block_size(short, drawable))
        }
    }

    /// A block of `amount` was recorded; the ledger now holds `spent`, and
    /// the pass on disk says `total`.
    pub fn credit(&mut self, amount: u64, spent: u64, total: Option<u64>) {
        self.in_hand += amount;
        self.drawn += amount;
        self.blocks += 1;
        self.observe(spent, total);
    }

    /// A spend was decided against a ledger holding `spent` and a pass whose
    /// total is `total`. A lower total applies from now on; a higher one is
    /// remembered for the message, never used.
    pub fn observe(&mut self, spent: u64, total: Option<u64>) {
        self.spent = Some(spent);
        if let Some(total) = total {
            self.total = self.total.min(total);
            self.disk_total = (total != self.total_at_start).then_some(total);
        }
    }

    /// The refusal for a reservation of `n` units that does not fit, where
    /// the fill had claimed `claimed` units: hallpass's words.
    #[must_use]
    pub fn short_message(&self, n: u64, claimed: u64) -> String {
        let left = claimed + self.in_hand + self.drawable();
        let used = self.total.saturating_sub(left);
        let mut message = format!(
            "spending {n} {COUNTER} would exceed the ceiling: {used} of {} already spent, {left} left; stop, or ask the owner to raise the ceiling in writing",
            self.total
        );
        if let Some(disk) = self.disk_total
            && disk > self.total_at_start
        {
            use std::fmt::Write as _;
            let _ = write!(
                message,
                " (the pass now says {disk}; this engine keeps to the {} it started with until it is restarted)",
                self.total_at_start
            );
        }
        message.push_str(". Nothing was recorded");
        message
    }

    /// bn-6e58: the refusal of a referenced send's unit when the ledger has
    /// none left under the total in force. Units in hand are not used for
    /// it: they were drawn for sends without a reference.
    #[must_use]
    pub fn dedicated_short_message(&self) -> String {
        let ledger = self.spent.unwrap_or(0);
        let mut message = format!(
            "a referenced send is charged its own unit in the ledger, and the ledger has none left: {ledger} of {} {COUNTER} already spent",
            self.total
        );
        if self.in_hand > 0 {
            use std::fmt::Write as _;
            let _ = write!(
                message,
                " ({} of them drawn by this engine for sends without --ref and not used yet; a referenced send does not use them)",
                self.in_hand
            );
        }
        message.push_str(
            "; stop, or ask the owner to raise the ceiling in writing. Nothing was recorded",
        );
        message
    }

    /// The status form.
    #[must_use]
    pub const fn status(&self) -> RequestsStatus {
        RequestsStatus {
            counter: COUNTER,
            total_at_start: self.total_at_start,
            total: self.total,
            spent: self.used(),
            ledger: self.spent,
            unused: self.stranded,
            carried: self.carried,
            in_hand: self.in_hand,
            left: self.left(),
            drawn: self.drawn,
            blocks: self.blocks,
            handed: self.handed,
        }
    }
}
