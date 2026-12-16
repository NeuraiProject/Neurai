// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
// Complete subtrees only. Compute a partial right edge on demand. This
// avoids reducing up to 100,000 leaves from scratch for each spend.
#[derive(Clone, Default)]
pub(crate) struct Paths {
    layers: Vec<Vec<Scalar>>,
    // A nonzero base is reserved for append-only wallet scans. Retain
    // the left sibling at each level that can carry into a new parent.
    base: usize,
}

impl Paths {
    pub(crate) fn len(&self) -> usize {
        self.base + self.layers.first().map_or(0, Vec::len)
    }

    pub(crate) fn complete(&self) -> bool {
        self.base == 0
    }

    fn offset(&self, level: usize) -> usize {
        // The root is at level 32 even on targets with 32-bit usize.
        ((self.base as u64) >> level) as usize & !1
    }

    pub(crate) fn record(&mut self, level: usize, value: Scalar) {
        if level == self.layers.len() {
            self.layers.push(Vec::new());
        }
        self.layers[level].push(value);
    }

    fn at(&self, level: usize, index: usize) -> Scalar {
        let local = index - self.offset(level);
        if let Some(value) = self.layers.get(level).and_then(|layer| layer.get(local)) {
            return *value;
        }
        if (index as u64) << level >= self.len() as u64 {
            return EMPTY[level];
        }
        node(
            self.at(level - 1, index * 2),
            self.at(level - 1, index * 2 + 1),
        )
    }

    pub(crate) fn path(&self, index: usize) -> Path {
        assert!(self.complete() && index < self.len());
        std::array::from_fn(|level| {
            let at = index >> level;
            (self.at(level, at ^ 1), at & 1 == 1)
        })
    }
}
