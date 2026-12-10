# KeyWitness long-term simulation

2 identities, 1 years, weekly op-key rotation (authorize + revoke), yearly controller
rotation, controllers migrate Ed25519 -> hybrid Ed25519+ML-DSA-65 at year 0, 2%/year domain
transfers (30-day delay). Weekly checkpoint, 4 Ed25519 witnesses. All signatures real.

| year | log entries | log MB | avg event B | max state B | evidence B | state proof len | consistency proof (1y) len | checkpoint ms | client verify ms | transfers |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | 108 | 0.1 | 770 | 365 | 1013 | 1 | 6 | 0.00 | 0.93 | 0 |

Simulated in 0 s. Log growth: 42 KB per identity-year.
Extrapolation (linear, same event mix): 10M domains -> 0.4 TB/year of log; with
daily rotation x7. State (one leaf per identity) does not grow with time, only with domains.

## Scaling with identities (full state-tree rebuild per checkpoint, R-SCALE-1)

| identities | checkpoint ms | evidence ms | state proof len |
|---|---|---|---|
| 1000 | 0.2 | 0.0 | 10 |
| 10000 | 2.8 | 0.0 | 14 |
| 100000 | 25.6 | 0.0 | 17 |
