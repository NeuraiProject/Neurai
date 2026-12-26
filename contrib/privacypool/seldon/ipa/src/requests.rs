// Copyright (c) 2026 The Neurai developers. Distributed under the MIT license.
pub(crate) struct Request {
    pub context: crate::circuit::Id,
    pub payment: u64,
    pub target: crate::circuit::Id,
}

// Spending requires only the destination's public address. The recipient
// independently checks the encrypted opening when scanning the chain.
pub(crate) fn authorized_recipient(
    kind: Kind,
    root: Scalar,
    (note, path): (Note, Path),
    second: (Note, Path),
    payer: &Wallet,
    to: &crate::delivery::Recipient,
    request: Request,
) -> Sample {
    // The wallet selects gross inputs before entering this prover.
    let fee = u64::from_le_bytes(request.context[..8].try_into().unwrap());
    let nf = note.nf();
    let value = match kind {
        Kind::Transfer => note.amount - fee,
        Kind::Withdrawal => 0,
        Kind::Split => request.payment,
        Kind::Join => note.amount + second.0.amount - fee,
    };
    let mut record = Vec::new();
    let (action, mut output) = if kind == Kind::Withdrawal {
        let target = request.target;
        (
            Action::Withdrawal { root, nf, target },
            Output::Withdrawal { target },
        )
    } else {
        let owner = to.owner;
        let rho = Scalar::random(OsRng);
        let cm = crate::circuit::commitment(owner, rho, nf, value);
        let (encrypted, sent) = payer.seal_payment(to, nf, value, rho);
        record = encrypted;
        let result = match kind {
            Kind::Transfer => (
                Action::Transfer { root, nf, cm },
                Output::Transfer { owner, rho },
            ),
            Kind::Split => {
                let change = note.amount - value - fee;
                let rest = payer.issue(nf, change);
                record.extend(payer.recipient().seal(nf, change, rest.rho));
                (
                    Action::Split {
                        root,
                        nf,
                        cm,
                        change: rest.cm(),
                    },
                    Output::Split {
                        owner,
                        rho,
                        value,
                        change,
                        change_rho: rest.rho,
                        change_hash: Scalar::ZERO,
                    },
                )
            }
            Kind::Join => (
                Action::Join {
                    root,
                    nf,
                    other: second.0.nf(),
                    cm,
                },
                Output::Join {
                    second: Box::new(second),
                    owner,
                    rho,
                    total: value,
                },
            ),
            Kind::Withdrawal => unreachable!(),
        };
        // The proof binds every byte, including the encrypted sender copy.
        record.extend_from_slice(&sent);
        result
    };
    let context = request.context;
    let tx = Tx {
        action,
        context: Some(context),
        amount: if action.private() {
            0
        } else {
            note.amount - fee
        },
        record,
        proof: vec![],
    };
    let effects = tx.effects();
    let record_hash = match &mut output {
        Output::Withdrawal { target } => {
            *target = effects.unwrap();
            Scalar::ZERO
        }
        Output::Split { change_hash, .. } => {
            let (payment, change) = tx.record.split_at(RECORD_SIZE);
            *change_hash = delivery_hash(change, effects, 1);
            delivery_hash(payment, effects, 0)
        }
        _ => delivery_hash(&tx.record, effects, 0),
    };
    Sample {
        tx,
        relation: Relation {
            fee,
            note,
            spend: Some((path, output)),
            record_hash,
        },
    }
}

fn public(kind: Kind, anchor: Scalar, tx: &Tx) -> Option<Vec<Fr>> {
    if tx.context.is_none()
        || !tx.valid_amount()
        || !tx.valid_record()
        || tx.action.commitments().any(|cm| cm == Scalar::ZERO)
    {
        return None;
    }
    let root = match (kind, tx.action) {
        (Kind::Transfer, Action::Transfer { root, .. })
        | (Kind::Withdrawal, Action::Withdrawal { root, .. }) => root,
        (
            Kind::Split,
            Action::Split {
                root, cm, change, ..
            },
        ) if cm != change => root,
        (
            Kind::Join,
            Action::Join {
                root, nf, other, ..
            },
        ) if nf != other => root,
        _ => return None,
    };
    if anchor != root {
        return None;
    }
    Some(tx.inputs().into_iter().map(scalar).collect())
}
