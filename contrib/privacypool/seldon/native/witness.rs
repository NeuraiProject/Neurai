// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
// Optional Seldon v1 wallet acceleration. Only a verified checkpoint defines the
// tree. The cache holds public commitments and their complete subtrees.
const PATH_MAGIC: &[u8; 4] = b"SLP1";

impl Session {
    fn path_cipher(&self, count: u64, root: Scalar) -> Option<Aes256Gcm> {
        // The journal key is already scoped by seed, network and profile.
        // Equal trees across empty blocks can reuse the same snapshot.
        let mut key = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::from_prk(&*self.key)
            .ok()?
            .expand_multi_info(
                &[
                    b"Neurai/Seldon/witness/v1",
                    &count.to_le_bytes(),
                    &root.to_repr(),
                ],
                &mut *key,
            )
            .ok()?;
        Some(Aes256Gcm::new((&*key).into()))
    }

    fn decode_paths(&self, mut record: &[u8], tree: &Tree) -> Option<Paths> {
        if tree.count > crate::LEGACY_PATH_LEAVES
            || record.len() != 32 + Paths::encoded_len(tree.count as usize)
            || take::<4>(&mut record)? != *PATH_MAGIC
        {
            return None;
        }
        let nonce = Nonce::from(take::<12>(&mut record)?);
        let root = tree.root();
        let plain = self
            .path_cipher(tree.count, root)?
            .decrypt(&nonce, record)
            .ok()?;
        Paths::decode(&plain, tree.count as usize, root)
    }

    // Before RESTORE and START. A bad checkpoint is an error. An absent
    // or unusable path record is a cache miss, with no partial state.
    pub fn load_paths(&mut self, data: &[u8]) -> Option<Vec<u8>> {
        if self.tip != EMPTY || self.sealed || self.paths.is_some() {
            return None;
        }
        let (record, checkpoint) = data.split_at_checked(data.len().checked_sub(SIZE)?)?;
        let tree = State::from_checkpoint(checkpoint)?.tree;
        self.paths = self.decode_paths(record, &tree);
        Some(if self.paths.is_some() {
            vec![1]
        } else {
            Vec::new()
        })
    }

    // After FINISH. A pending transfer or a block with no new commitments
    // cannot change the confirmed subtrees and should not rewrite them.
    pub fn save_paths(&self, parent: &[u8], resumed: bool) -> Option<Vec<u8>> {
        if !self.sealed {
            return None;
        }
        let Some(paths) = &self.paths else {
            return Some(Vec::new());
        };
        // The single-record comparison mode can always replay the chain.
        if self.tree.count > crate::LEGACY_PATH_LEAVES {
            return Some(Vec::new());
        }
        if resumed {
            let prior = State::from_checkpoint(parent.get(32..)?)?;
            if self.tree.count == prior.tree.count {
                return Some(Vec::new());
            }
        }
        let root = self.tree.root();
        let plain = paths.encode(self.tree.count as usize, root)?;
        let mut nonce = [0; 12];
        OsRng.try_fill_bytes(&mut nonce).ok()?;
        let mut result = Vec::with_capacity(32 + plain.len());
        result.extend(PATH_MAGIC);
        result.extend(nonce);
        result.extend(
            self.path_cipher(self.tree.count, root)?
                .encrypt(&Nonce::from(nonce), plain.as_slice())
                .ok()?,
        );
        Some(result)
    }
}
