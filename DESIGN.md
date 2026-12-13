# Design notes

The ruleset is the product. Everything else exists to make sure the ruleset is correct, applied in the right order, and
removable without leaving you offline.

## Modules

| Module | Responsibility | Why it is separate |
|---|---|---|
| `config.py` | Parse wg-quick format into facts (addresses, DNS, endpoints, fwmark, MTU) and validate them. | A bad config must fail before anything touches the kernel. |
| `rules.py` | Generate the nftables text, deterministically, with a digest. | Pure function: testable without root, diffable between versions. |
| `dns.py` | Pin the resolver, and optionally disable LLMNR/mDNS. | DNS is the same failure mode as routing but needs different tools. |
| `state.py` | Lock, snapshot, apply, roll back, record. | The state machine is where outages come from. |
| `probe.py` | Turn probe results into verdicts with evidence. | A boolean cannot be audited; "blocked, exit 7" can. |
| `cli.py` | Argument parsing and printing. | No logic worth testing lives here. |

## Ordering guarantees (asserted by tests)

`up` does, in this order:

1. Take an exclusive lock on `/run/vanish/lock` — two concurrent applies would otherwise overwrite the snapshot with a
   half-applied ruleset.
2. Snapshot the live ruleset (`nft list ruleset` → `/run/vanish/nft.before`).
3. Write and apply the generated ruleset.
4. Bring the tunnel up (`wg-quick up`).
5. Pin DNS (`resolvectl`).

The snapshot is taken **before** anything changes: a rollback that has nothing to roll back to is not a rollback.
If step 3 fails, the snapshot is restored and the process exits non-zero. If step 4 fails, the same. If step 5 fails, the
failure is reported but the tunnel stays up — losing DNS while the tunnel works is a degraded state, not a reason to
expose traffic again.

`down` reverses it: tunnel down, ruleset restored from the snapshot, state file removed.

## Determinism

`rules.generate()` is a pure function of the config plus the flags. The same inputs produce byte-identical output, and
`digest()` hashes it to 16 hex characters so `status` and `up` can be compared without diffing a wall of text. A ruleset
that changes when nothing changed is a bug you cannot see.

## Why one `inet` table

A single `inet` table with three chains (output, input, forward) means IPv4 and IPv6 are governed together. Two tables
family-split is how IPv6 rules get forgotten — the exact failure this tool exists to prevent.

## Why every accept carries a comment

The ruleset is read by humans in a hurry, usually during an incident. An `accept` with no stated reason is indistinguishable
from a mistake, and the next person to edit the file will either delete it or trust it blindly. Both are bad.

## Testing strategy

29 tests, no root, no kernel:

- **Pure-function tests** over `rules.generate` — policy, allows, flags, determinism, comment coverage.
- **FakeRunner** — a callable with the same surface as the real runner that records command order and can be told to fail
  a specific command. This is how rollback, ordering and the DNS-degraded path are tested without touching nftables.
- **CLI subprocess tests** — exit codes and JSON shape for `rules`, `doctor`, `systemd-unit`, and the config-error path.

What is deliberately not tested, because pretending otherwise would be worse: applying rules to a live kernel, and the
tunnel carrying traffic.
