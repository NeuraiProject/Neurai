// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
// Canonical complete subtrees, layer by layer. The verified leaf count
// determines every allocation. Partial right edges are computed on demand.
use ff::PrimeField;

impl Paths {
    #[cfg(test)]
    pub(crate) fn leaves_since(&self, first: usize) -> Option<&[Scalar]> {
        if !self.complete() {
            return None;
        }
        self.layers
            .first()
            .map_or(&[][..], Vec::as_slice)
            .get(first..)
    }

    pub(crate) fn encoded_len(count: usize) -> usize {
        (2 * count - count.count_ones() as usize) * 32
    }

    pub(crate) fn encode(&self, count: usize, root: Scalar) -> Option<Vec<u8>> {
        if !self.complete() || self.len() != count || self.at(DEPTH, 0) != root {
            return None;
        }
        let mut bytes = Vec::with_capacity(Self::encoded_len(count));
        for layer in &self.layers {
            for value in layer {
                bytes.extend(value.to_repr());
            }
        }
        (bytes.len() == Self::encoded_len(count)).then_some(bytes)
    }

    pub(crate) fn decode(mut bytes: &[u8], count: usize, root: Scalar) -> Option<Self> {
        if bytes.len() != Self::encoded_len(count) {
            return None;
        }
        let mut paths = Self::default();
        let mut width = count;
        while width > 0 {
            let (layer, rest) = bytes.split_at_checked(width * 32)?;
            let mut values = Vec::with_capacity(width);
            for word in layer.chunks_exact(32) {
                values.push(Option::<Scalar>::from(Scalar::from_repr(
                    word.try_into().ok()?,
                ))?);
            }
            paths.layers.push(values);
            bytes = rest;
            width >>= 1;
        }
        (bytes.is_empty() && paths.at(DEPTH, 0) == root).then_some(paths)
    }
}

// A segment owns the nodes completed by leaves [start, end). At level L
// these are exactly [start >> L, end >> L), including cross-segment carries.
impl Paths {
    // A segment boundary is even. Layer zero needs only the partial
    // segment. Higher layers may also need one preceding complete node.
    pub(crate) fn edge(&self, base: usize) -> Option<Self> {
        if base < self.base || base > self.len() || !base.is_multiple_of(2) {
            return None;
        }
        let mut edge = Self {
            base,
            layers: Vec::with_capacity(self.layers.len()),
        };
        for (level, layer) in self.layers.iter().enumerate() {
            let skip = edge.offset(level) - self.offset(level);
            edge.layers.push(layer.get(skip..)?.to_vec());
        }
        Some(edge)
    }

    pub(crate) fn matches(&self, count: usize, root: Scalar) -> bool {
        self.len() == count && self.at(DEPTH, 0) == root
    }


    pub(crate) fn segment(&self, start: usize, end: usize) -> Option<Vec<u8>> {
        if start < self.base || start >= end || end > self.len() {
            return None;
        }
        let mut bytes = Vec::with_capacity(Self::encoded_len(end) - Self::encoded_len(start));
        for (level, layer) in self.layers.iter().enumerate() {
            let first = self.offset(level);
            for value in layer.get((start >> level) - first..(end >> level) - first)? {
                bytes.extend(value.to_repr());
            }
        }
        Some(bytes)
    }

    pub(crate) fn append_segment(&mut self, bytes: &[u8], end: usize, total: usize) -> Option<()> {
        let start = self.len();
        if start >= end
            || end > total
            || bytes.len() != Self::encoded_len(end) - Self::encoded_len(start)
        {
            return None;
        }
        let mut words = bytes.chunks_exact(32);
        let mut level = 0;
        while end >> level > 0 {
            if level == self.layers.len() {
                // Leave room for the next block without doubling big layers.
                self.layers.push(Vec::with_capacity((total + 256) >> level));
            }
            let layer = &mut self.layers[level];
            if layer.len() != start >> level {
                return None;
            }
            for _ in (start >> level)..(end >> level) {
                layer.push(Option::<Scalar>::from(Scalar::from_repr(
                    words.next()?.try_into().ok()?,
                ))?);
            }
            level += 1;
        }
        words.next().is_none().then_some(())
    }
}
