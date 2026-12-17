// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
// Fixed-size fields for the isolated network. No length supplied
// by the sender controls an allocation.
impl Action {
    pub fn tag(self) -> u8 {
        match self {
            Self::Deposit { .. } => 1,
            Self::Transfer { .. } => 2,
            Self::Withdrawal { .. } => 3,
            Self::Split { .. } => 4,
            Self::Join { .. } => 5,
        }
    }
    pub fn fields(self) -> Vec<Id> {
        match self {
            Self::Deposit { funding, cm } => vec![funding, cm.to_repr()],
            Self::Transfer { root, nf, cm } => [root, nf, cm].map(|x| x.to_repr()).to_vec(),
            Self::Withdrawal { root, nf, target } => {
                vec![root.to_repr(), nf.to_repr(), target]
            }
            Self::Split {
                root,
                nf,
                cm,
                change,
            } => [root, nf, cm, change].map(|x| x.to_repr()).to_vec(),
            Self::Join {
                root,
                nf,
                other,
                cm,
            } => [root, nf, other, cm].map(|x| x.to_repr()).to_vec(),
        }
    }
}

fn read_id(input: &mut &[u8]) -> Option<Id> {
    let bytes = input.get(..32)?.try_into().ok()?;
    *input = &input[32..];
    Some(bytes)
}
fn scalar(input: &mut &[u8]) -> Option<F> {
    F::from_repr(read_id(input)?).into()
}

impl Tx {
    // All public effects have a unique encoding. Signatures, witnesses and
    // the proof itself are excluded to avoid circular dependencies.
    pub fn effects(&self) -> Option<Id> {
        let context = self.context?;
        let mut digest = Sha256::new()
            .chain_update(b"Neurai/Seldon/effects/v1")
            .chain_update(context)
            .chain_update([self.action.tag()])
            .chain_update(self.amount.to_le_bytes());
        for field in self.action.fields() {
            digest.update(field);
        }
        Some(digest.chain_update(&self.record).finalize().into())
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = vec![self.action.tag()];
        bytes.extend(self.amount.to_le_bytes());
        for field in self.action.fields() {
            bytes.extend(field);
        }
        bytes.extend(&self.proof);
        bytes.extend(&self.record);
        bytes
    }
    // The full decoder and the internal mempool reservation decoder must
    // agree on the exact order, amount and number of public fields.
    pub fn header(bytes: &[u8]) -> Option<(Action, u64, &[u8])> {
        if bytes.len() > MAX_ROW {
            return None;
        }
        let amount = u64::from_le_bytes(bytes.get(1..9)?.try_into().ok()?);
        let mut input = &bytes[9..];
        let action = match bytes[0] {
            1 => Action::Deposit {
                funding: read_id(&mut input)?,
                cm: scalar(&mut input)?,
            },
            2 => Action::Transfer {
                root: scalar(&mut input)?,
                nf: scalar(&mut input)?,
                cm: scalar(&mut input)?,
            },
            3 => Action::Withdrawal {
                root: scalar(&mut input)?,
                nf: scalar(&mut input)?,
                target: read_id(&mut input)?,
            },
            4 => Action::Split {
                root: scalar(&mut input)?,
                nf: scalar(&mut input)?,
                cm: scalar(&mut input)?,
                change: scalar(&mut input)?,
            },
            5 => Action::Join {
                root: scalar(&mut input)?,
                nf: scalar(&mut input)?,
                other: scalar(&mut input)?,
                cm: scalar(&mut input)?,
            },
            _ => return None,
        };
        Some((action, amount, input))
    }
}
