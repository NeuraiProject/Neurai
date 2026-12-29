# Seldon payment verification and account disclosure

Seldon lets a sender prove a single private XNA payment without sharing an account key. An account holder can also grant read-only access to one account. Neither method identifies previous holders or reconstructs the history of funds across private accounts.

This pilot used test funds on regtest and on an isolated chain with Neurai testnet parameters. Testnet activates Seldon at block 10. Mainnet activation is independent of Positronic and remains unscheduled. The pilot documents technical capabilities and their limits. The results do not establish regulatory compliance or replace an independent cryptographic audit.

## Direct deposits and withdrawals

An exchange can use Legacy P2PKH addresses for transparent deposits. Seldon rejects direct deposits from P2PKH outputs and direct withdrawals to P2PKH addresses. The same rule applies to every participant, regardless of who controls the address.

Direct pool operations support P2SH and active AuthScript programs for contracts (v1), post-quantum signatures (v2) and ECDSA signatures (v3). The rule applies only to the deposit input and the withdrawal output. A later transparent transaction can spend a withdrawal output and pay a Legacy address.

## Verifying a private payment

1. **Generate a receiving address.** Bob runs `getnewprivateaddress` in his test wallet. Each call reserves one of 64 accounts. The address starts with `xsel534c4131` and contains 2,596 characters. Bob sends Alice the full address, and they confirm it over a trusted channel.
2. **Send XNA.** Alice uses `privatesend` or the private send option in Neurai-Qt. The wallet checks the `SLA1` marker, network, checksum and recipient data. A valid address alone does not establish Bob's identity.
3. **Verify the payment.** After confirmation, Alice obtains a proof with `getprivatepaymentproof`. A verifier calls `verifyprivatepaymentproof` with the transaction ID, block height, Bob's address, the agreed amount in base units and the proof. No account key is required.
4. **Review an account if needed.** If Alice shares a read key, the verifier imports it with `importprivateviewkey` and supplies Alice's address obtained independently. The node checks that the key matches her address. The key type determines which activity the verifier can see.

The `SLA1` marker is part of key derivation. Generate fresh test addresses and export their read keys with the same build. Editing an address prefix cannot convert an existing account. See the [SLA1 address format](../contrib/privacypool/seldon/README.md#sla1-private-addresses) and the [account disclosure guide](seldon-audit.md) for the RPC workflow and reproducible tests.

## What each form of evidence shows

| Evidence | What a verifier can establish | Limits |
| --- | --- | --- |
| Payment proof | The first private output of a confirmed transaction matches the supplied address and amount. Changing either invalidates the proof. | Anyone can copy or reuse the proof. It does not identify the payer or prove that a particular person received the funds. |
| Incoming key | The account received specific notes, including change. | The key cannot identify spent notes. Total receipts can exceed the current balance. |
| Audit key | A reader without a spending wallet can match notes to spends and read outgoing payment records from compatible wallets. | Access covers one account. A custom wallet can produce unreadable outgoing records. |
| Account report | An authorized reader can reproduce balances, amounts, transaction references and the closing block for a specified interval. | The JSON report is unsigned and editable. Verify it against the chain. Restricting the reporting interval does not restrict a copied key. |

**Use disposable accounts and synthetic data.** Exported read keys expose past and future activity within their scope. Ending a local session does not revoke other copies. Keep keys out of logs, issue reports and version control.

## Worked example

The [account disclosure test](../test/functional/feature_seldon_audit.py) covers the following transactions. All amounts are in XNA.

| Transaction | Fee | Alice's private balance | Bob's private balance |
| --- | ---: | ---: | ---: |
| Alice spends a 1.1 XNA transparent output to deposit 1 XNA into Seldon. | 0.1 | 1.0 | 0.0 |
| Alice spends her 1 XNA note, pays Bob 0.3 XNA and receives 0.6 XNA in change. | 0.1 | 0.6 | 0.3 |
| Bob withdraws 0.2 XNA to his own ECDSA v3 address. | 0.1 | 0.6 | 0.0 |

Alice's report counts both the 1 XNA deposit and the 0.6 XNA change as receipts. Subtracting the 1 XNA spent note from 1.6 XNA in receipts gives a closing balance of 0.6 XNA. The fee is already reflected in the change.

If Bob later spends the withdrawal output in a transparent payment to an exchange's Legacy address, the exchange can verify that link on the public chain. The link alone does not reveal who paid Bob privately or who held the funds before that payment.

## EU references

- [MiCA, Article 76(3) — Operation of a trading platform for crypto-assets](https://www.esma.europa.eu/publications-and-data/interactive-single-rulebook/mica/article-76-operation-trading-platform-crypto)
- [Regulation (EU) 2024/1624, Articles 2, 79 and 90](https://eur-lex.europa.eu/eli/reg/2024/1624/oj/eng/pdf)
- [European Banking Authority — Travel Rule Guidelines](https://www.eba.europa.eu/sites/default/files/2024-07/6de6e9b9-0ed9-49cd-985d-c0834b5b4356/Travel%20Rule%20Guidelines.pdf)
