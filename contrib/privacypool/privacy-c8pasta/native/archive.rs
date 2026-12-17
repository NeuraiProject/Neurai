// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
// Archival recovery bypasses the normal receipt journal. Scan bounded
// ranges of confirmed positions. Each pass consumes all spends, including
// pending reservations. Only a fully reconciled view can leave the session.
use crate::circuit::DEPTH;
#[cfg(test)]
const RECOVERY_WINDOW: u64 = 100_000;
#[cfg(test)]
const _: () = assert!(RECOVERY_WINDOW as usize + 2 * LIMIT <= MAX_NOTES);

#[cfg(test)]
struct Archive {
    parent: Id,
    offset: u64,
    count: Option<u64>,
    minconf: u32,
    owner: u32,
    amount: u64,
    totals: Zeroizing<[u64; 6]>,
    exact: Option<(Id, Entry)>,
}

struct PathReplay {
    tree: Tree,
    height: u32,
    tip: Id,
    targets: Vec<(Siblings, u32)>,
    indexed: bool,
}

impl PathReplay {
    // Only the birth block and blocks completing a right sibling can change
    // the retained path. A single block may satisfy several requests, even
    // for both inputs of a join. Positions are zero based, including 2^32-1.
    fn next_request(&self, total: u64) -> Option<(u64, u32)> {
        self.targets
            .iter()
            .filter_map(|(target, birth)| {
                if target.position >= self.tree.count {
                    return Some((target.position, *birth));
                }
                (0..DEPTH).find_map(|level| {
                    let at = target.position >> level;
                    let end = (at + 2) << level;
                    (at & 1 == 0 && end > self.tree.count && end <= total).then_some((end - 1, 0))
                })
            })
            // A second receipt may identify the same position as a carry.
            // In that case its height saves a search through empty blocks.
            .min_by_key(|&(pos, birth)| (pos, birth == 0))
    }

    fn request_bytes(&self, total: u64) -> Vec<u8> {
        let Some((pos, hint)) = self.next_request(total) else {
            return Vec::new();
        };
        let mut out = pos.to_le_bytes().to_vec();
        out.extend(hint.to_le_bytes());
        out
    }
}

// Retain complete siblings as each carry is produced. Any unfinished
// right sibling comes from the authenticated final frontier.
struct Siblings {
    position: u64,
    nodes: [Option<Scalar>; DEPTH],
}

impl Siblings {
    fn new(position: u64) -> Self {
        Self {
            position,
            nodes: [None; DEPTH],
        }
    }

    fn record(&mut self, pos: u64, level: usize, value: Scalar) {
        if level < DEPTH && (pos >> level) == ((self.position >> level) ^ 1) {
            self.nodes[level] = Some(value);
        }
    }

    fn finish(self, tree: &Tree) -> Option<(u64, Path)> {
        if self.position >= tree.count {
            return None;
        }
        let mut path = [(crate::state::EMPTY[0], false); DEPTH];
        for (level, slot) in path.iter_mut().enumerate() {
            let at = self.position >> level;
            let start = (at ^ 1) << level;
            let sibling = if start >= tree.count {
                crate::state::EMPTY[level]
            } else if start + (1u64 << level) > tree.count {
                tree.root_at(level)
            } else {
                self.nodes[level]?
            };
            *slot = (sibling, at & 1 == 1);
        }
        Some((self.position, path))
    }
}

impl Session {
    fn initial_height(&self) -> Option<u32> {
        u32::from_le_bytes(self.network[32..].try_into().ok()?).checked_sub(1)
    }

    #[cfg(test)]
    pub fn begin_archive(&mut self, mut bytes: &[u8]) -> Option<Vec<u8>> {
        let parent = take(&mut bytes)?;
        let minconf = height(&mut bytes)?;
        let owner = height(&mut bytes)?;
        let amount = u64::from_le_bytes(take(&mut bytes)?);
        if !bytes.is_empty()
            || parent == EMPTY
            || self.sealed
            || self.tip != EMPTY
            || self.paths.is_some()
            || !self.notes.is_empty()
            || !self.old.is_empty()
            || self.extra.archive.is_some()
            || amount > MAX_MONEY
            || (owner as usize >= self.wallets.len() && (owner != PENDING || amount != 0))
        {
            return None;
        }
        self.extra.archive = Some(Archive {
            parent,
            minconf,
            owner,
            amount,
            offset: 0,
            count: None,
            exact: None,
            totals: Zeroizing::new([0; 6]),
        });
        self.tip = parent;
        Some(Vec::new())
    }

    #[cfg(test)]
    pub fn archive_page(&mut self, page: &[u8], pending: bool) -> Option<Vec<u8>> {
        let base = self.extra.archive.as_ref()?.offset;
        let changes = self.decode_window(page, pending, base..base + RECOVERY_WINDOW)?;
        self.apply_changes(changes)?;
        Some(Vec::new())
    }

    #[cfg(test)]
    pub fn finish_window(&mut self, tip: &[u8], h: u32) -> Option<Vec<u8>> {
        let mut a = self.extra.archive.take()?;
        if self.sealed
            || tip != self.tip
            || h != self.height
            || h <= self.initial_height()?
            || a.count.is_some_and(|count| count != self.tree.count)
        {
            return None;
        }
        self.add_totals(a.minconf, a.owner, &mut a.totals)?;
        if a.amount != 0 && a.exact.is_none() {
            if let Some((_, id, _)) = self.select(a.owner, a.amount, true) {
                a.exact = Some((id, self.notes.remove(&id)?));
            }
        }
        self.notes.clear();
        a.offset += RECOVERY_WINDOW;
        if a.offset < self.tree.count {
            a.count = Some(self.tree.count);
            self.tree = Tree::new();
            self.tip = a.parent;
            self.height = self.initial_height()?;
            self.extra.archive = Some(a);
            return Some(Vec::new());
        }
        self.sealed = true;
        let result = self
            .summary_from(a.minconf, a.owner, *a.totals)?
            .into_bytes();
        if let Some((id, entry)) = a.exact {
            self.notes.insert(id, entry);
        }
        Some(result)
    }

    pub fn begin_paths(&mut self, mut input: &[u8], owner: u32, indexed: bool) -> Option<Vec<u8>> {
        let parent = take(&mut input)?;
        let amount = u64::from_le_bytes(take(&mut input)?);
        let [withdraw] = take(&mut input)?;
        if !input.is_empty()
            || withdraw > 1
            || !self.sealed
            || parent == EMPTY
            || self.extra.replay.is_some()
            || !self.recovered.is_empty()
        {
            return None;
        }
        if self.paths.is_some() {
            return Some(Vec::new());
        }
        let Some((_, first, second)) = self.select(owner, amount, withdraw == 1) else {
            return Some(Vec::new());
        };
        let target = |id| {
            let entry = self.notes.get(&id)?;
            (entry.position < self.tree.count && entry.created <= self.height)
                .then(|| (Siblings::new(entry.position), entry.created))
        };
        let mut targets = vec![target(first)?];
        if first != second {
            targets.push(target(second)?);
        }
        let replay = PathReplay {
            tree: Tree::new(),
            height: self.initial_height()?,
            tip: parent,
            targets,
            indexed,
        };
        let result = if indexed {
            replay.request_bytes(self.tree.count)
        } else {
            vec![1]
        };
        self.extra.replay = Some(replay);
        Some(result)
    }

    pub fn path_block(&mut self, mut page: &[u8]) -> Option<Vec<u8>> {
        let initial = self.initial_height()?;
        let replay = self.extra.replay.as_mut()?;
        let h = height(&mut page)?;
        let parent = take::<32>(&mut page)?;
        let tip = take::<32>(&mut page)?;
        if h <= replay.height
            || h > self.height
            || parent == EMPTY
            || (h == replay.height + 1 && parent != replay.tip)
            || (h == self.height && tip != self.tip)
            || tip == parent
            || tip == EMPTY
        {
            return None;
        }
        let (checkpoint, mut rows) = page.split_at_checked(SIZE)?;
        let expected = State::from_checkpoint(checkpoint)?.tree;
        if replay.indexed {
            let (pos, hint) = replay.next_request(self.tree.count)?;
            // The node supplies the sealed checkpoint of the immediate
            // predecessor on the pinned active branch. Replay this entire
            // block and require its exact successor, even for the last leaf.
            let before = if h == initial + 1 {
                Tree::new()
            } else {
                let (prior, rest) = rows.split_at_checked(SIZE)?;
                rows = rest;
                State::from_checkpoint(prior)?.tree
            };
            if (hint != 0 && hint != h)
                || before.count > pos
                || pos >= expected.count
                || expected.count > self.tree.count
                || (expected.count == self.tree.count && expected != self.tree)
                || before.count < replay.tree.count
                || (before.count == replay.tree.count && before != replay.tree)
                || (h == replay.height + 1 && before != replay.tree)
            {
                return None;
            }
            replay.tree = before;
        } else if h != replay.height + 1 {
            return None;
        }
        let mut count = 0;
        while !rows.is_empty() {
            count += 1;
            if count > LIMIT {
                return None;
            }
            take::<32>(&mut rows)?;
            let size = u16::from_le_bytes(take(&mut rows)?) as usize;
            let (body, rest) = rows.split_at_checked(size)?;
            rows = rest;
            for cm in carrier(body)?.action.commitments() {
                let pos = replay.tree.count;
                if replay.indexed {
                    for (target, birth) in &mut replay.targets {
                        if target.position == pos {
                            if *birth != h {
                                return None;
                            }
                            target.nodes = replay.tree.next_left_siblings();
                        }
                    }
                }
                replay
                    .tree
                    .append_recording(cm, |level, v| {
                        for (target, _) in &mut replay.targets {
                            target.record(pos, level, v);
                        }
                    })
                    .ok()?;
            }
        }
        if replay.tree != expected {
            return None;
        }
        replay.tip = tip;
        replay.height = h;
        Some(if replay.indexed {
            replay.request_bytes(self.tree.count)
        } else {
            Vec::new()
        })
    }

    pub fn finish_paths(&mut self) -> Option<Vec<u8>> {
        let replay = self.extra.replay.take()?;
        if replay.indexed {
            if replay.next_request(self.tree.count).is_some() {
                return None;
            }
        } else if self.tree != replay.tree || self.height != replay.height || self.tip != replay.tip
        {
            return None;
        }
        self.recovered = replay
            .targets
            .into_iter()
            .map(|(s, _)| s.finish(&self.tree))
            .collect::<Option<Vec<_>>>()?;
        Some(Vec::new())
    }
}
