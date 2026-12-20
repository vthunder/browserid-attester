# browserid-attester

Status: **deployed for testing** at `attester.browserid.me`: DNS over TCP on
port 5300, key and log at
`https://attester.browserid.me/key` and `/log`. Two network locations, both
with one provider. No notices are sent yet.

The attester is the fallback trust anchor of BrowserID protocol v2. It reads
a domain's `_browserid` TXT record, checks it, and re-signs it verbatim in
DNSSEC format under its own ML-DSA-44 key (DNSSEC algorithm 18). Verifiers
pin the attester's key and use its answer for any domain whose real DNSSEC
chain is not signed with algorithm 18 end to end. Today that is every domain.

Spec: browserid-ng `docs/specs/browserid-ng-protocol-v2-patch.md` §3.4.

## What a query gets

Ask it `TXT _browserid.<domain>.` over TCP, like any DNS server (TLS is optional and off in the deployment). The
zone is the root name; `DNSKEY .` returns the key.

| The attester's view of the domain | Answer |
|---|---|
| It has a `v=browserid2` record that the rules allow | The domain's TXT record and an RRSIG, valid at most 7 days |
| It has no such record, or the rules deny it | An NSEC and RRSIG saying the name has no TXT |
| It cannot tell right now | SERVFAIL. Not a denial |

A domain is checked the first time anyone asks about it, and every hour
after that while the attester holds state for it.

## A check

1. Each network location walks from the root servers to the domain's
   authoritative servers, over TCP, and asks every server of the zone. The
   servers must agree, and so must the locations.
2. If every delegation on the way carried a DS record, the domain is
   DNSSEC-signed. The attester then also validates the real chain, and it
   must prove the same records.
3. The issuer's support document is fetched for its keys, its contact
   address and its key statement. This step is optional.

If any step cannot be completed, nothing changes: the attester keeps
answering from the last good check for up to 24 hours, then answers
SERVFAIL.

## The change rules

| Seen | Result |
|---|---|
| A first record | Signed at once |
| Same keys as before, anything else changed | Signed at once |
| Different keys, with a key statement signed by a previous key | Signed at once |
| Different keys, no key statement | Denied for 72 hours, then signed |
| The previous keys again, during those 72 hours | The change is cancelled; signed at once |
| No record | Denied at once. The keys are remembered for 30 days |
| A record within those 30 days | The same keys: signed at once. Other keys: a change, as above |
| Any record, for a domain on the hold list | Signed only if an operator approved that key set |

An operator can end a wait: `browserid-attester forget <domain>` removes
everything remembered for the domain, so the record it publishes now is a
first record. The log gets a `forgotten` entry naming the keys dropped. Run
it with the attester stopped; the log has one writer and the command refuses
otherwise. Nobody is emailed. It is for a domain whose owner you know, such
as your own: it removes the protection the wait gives.

Every signed record, denial of a known domain, and pending change goes to
the public log first, with what each location saw. The contact address of
the *previous* record gets an email.

## Choices the spec leaves open

These are this implementation's readings. They are open to change.

- **A key statement must be newer than the keys it replaces.** Its `iat`
  may not be before the time the previous set was first signed. An old
  statement cannot be replayed.
- **Absence in a signed domain.** The chain validator cannot check NSEC3
  denials. When the servers and locations agree a signed domain has no
  record but the denial cannot be validated, the attester denies anyway and
  the log says so. A *record* in a signed domain always needs a valid chain.
- **An alias (CNAME) at `_browserid.<domain>` is refused.**
- **The hold list is a file**, `hold.json` in the data directory: domain to
  approved key sets. If it cannot be read, nothing new is signed.
- **The log is a hash chain, not a Merkle tree.** Each line names the hash
  of the line before; `/log/head` is signed with the attester key under the
  ML-DSA context `browserid-attester-log-head-v1`, so a head can never pass
  as a DNSSEC signature.
- **Limits.** 10 queries a second per client address, 1024 connections, 16
  checks at once. Over the limit, a client gets a closed connection or
  SERVFAIL.

## Run

```
browserid-attester keygen attester.key   # writes the secret, prints the public key
browserid-attester serve
browserid-attester probe                 # a network location for an attester elsewhere
browserid-attester run                   # serve, or probe when ATTESTER_MODE=probe (the image's command)
browserid-attester forget example.com    # with the attester stopped: drop what is remembered for a domain
```

| Variable | Meaning | Default |
|---|---|---|
| `ATTESTER_KEY_FILE` | The key file from `keygen` | required |
| `ATTESTER_DATA` | Directory for `state.json`, `log.jsonl`, `hold.json` | `data` |
| `ATTESTER_DNS_LISTEN` | DNS over TCP | `0.0.0.0:53` |
| `ATTESTER_DOT_LISTEN` | DNS over TLS; needs the next two | off |
| `ATTESTER_TLS_CERT`, `ATTESTER_TLS_KEY` | PEM files, re-read every 12 hours | |
| `ATTESTER_HTTP_LISTEN` | Key, log and state over HTTP | `0.0.0.0:$PORT`, or 5000 |
| `ATTESTER_LOCATION` | This host's name in the log | `local` |
| `ATTESTER_PROBES` | Other locations: `name=https://host,name=https://host` | none |
| `ATTESTER_PROBE_TOKEN` | Shared secret between attester and probes, 32+ characters | |
| `ATTESTER_RESOLVER` | Resolver used to fetch real DNSSEC chains (validated locally) | `8.8.8.8:53` |
| `ATTESTER_SMTP_URL`, `ATTESTER_NOTICE_FROM` | Where notices are sent from | no notices |
| `ATTESTER_PUBLIC_URL` | Base URL of the HTTP interface, for links in notices | |

With one location the agreement check does nothing; the attester says so at
start. Add locations by running `probe` on other hosts and listing them in
`ATTESTER_PROBES`.

HTTP: `GET /key`, `GET /log?from=N`, `GET /log/head`, `GET /domain/<name>`.

## Code

| File | What |
|---|---|
| `zone.rs` | The signer: TXT answers, NSEC denials, the DNSKEY |
| `server.rs` | DNS over TCP and TLS |
| `lookup.rs` | The walk from the root to a domain's servers |
| `check.rs` | One check: locations, agreement, DNSSEC, support document |
| `record.rs` | The `_browserid` record and key statements |
| `policy.rs` | The change rules, as a pure function |
| `store.rs` | State and the log |
| `service.rs` | Ties them together: on-demand checks, the schedule, the hold list |
| `notice.rs`, `http.rs` | Email notices; the HTTP interface |

```
cargo test
```

Depends on [vthunder/dnssec-prover](https://github.com/vthunder/dnssec-prover),
a fork with algorithm 18 support, pinned by revision.
