# browserid-attester

Status: **early scaffold, not deployed.** Only the zone signer exists.

The attester is the fallback trust anchor of BrowserID protocol v2. It reads
a domain's `_browserid` TXT record, checks it, and re-signs it verbatim in
DNSSEC format under its own ML-DSA-44 key (DNSSEC algorithm 18). Verifiers
pin the attester's key and use its answer for any domain whose real DNSSEC
chain is not signed with algorithm 18 end to end. Today that is every domain.

Spec: browserid-ng `docs/specs/browserid-ng-protocol-v2-patch.md` §3.4.

## Parts

| Part | State |
|---|---|
| Zone signer: root-name zone, algorithm 18, RRSIGs of at most 7 days | done, positive answers only |
| NSEC denials | not started |
| Checker: reads records over TCP from a configured list of network locations | not started |
| Change handling: key statements, 72-hour denial, 30-day memory, hold list | not started |
| Public append-only log | not started |
| Email notices | not started |
| DNS service over TCP and TLS | not started |

## Build

```
cargo test
```

Depends on [vthunder/dnssec-prover](https://github.com/vthunder/dnssec-prover),
a fork with algorithm 18 support, pinned by revision.
