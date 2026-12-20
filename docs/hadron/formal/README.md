# Symbolic models (Tamarin)

Each `.spthy` file here is a Tamarin model of one part of hadron's key
protocol. This page says how they are made and what they do and do not
show.

## What a model is made from

Both the docs and the code, in this order:

1. **The claim comes from the docs.** A model takes one or more rows of
   [`../INVARIANTS.md`](../INVARIANTS.md) (named in its header: S7, R6,
   G6 and so on) and the keys a thief may hold from
   [`../THREAT_MODEL.md`](../THREAT_MODEL.md).
2. **The rules come from the code.** The Rust functions that enforce the
   claim are read, and each check they make becomes a premise or a
   restriction of a rule. The header names those functions. Where the
   code and the docs disagree, the model follows the code and the
   disagreement is recorded as a finding.
3. **What is left out is listed.** Each header has a paragraph "The
   model's own" (bounds and simplifications: a line of at most three
   keys, one succession key a user) and "Not modelled".

## What ties a model to the code

Nothing mechanical. A model is a hand transcription of the checks as
they were read on the day; a later change to the Rust does not fail any
lemma. Whoever changes a function a header names must read the model
again. This is the difference from the Stateright models (in
`crates/matrix-sdk`), which drive the real Rust.

MLS itself (TreeKEM, the key schedule) is not modelled: a group is a set
of leaves. Signatures, encryption and HPKE are perfect (Dolev-Yao).

## How a model is laid out

- **A lemma that the model runs** (an honest trace exists), so that the
  other lemmas are not true of an empty model.
- **The invariant**, as an all-traces lemma, with the thief's keys that
  break it as its exceptions.
- **The table:** for each key a thief may hold alone, an `exists-trace`
  lemma asking for an attack. "falsified - no trace found" means no
  attack; "verified" means Tamarin found one.
- **Helper lemmas** marked `[reuse]`. Tamarin assumes these when proving
  later lemmas, so each is proved on its own.

A flag (`-DNAME`) switches one check off or on, to show what that check
buys. The default is the code as it is:

| Model | Asks | Flag |
|---|---|---|
| `leaf_succession` | who may act as a user whose devices share a leaf (S1, S2, S3, S5) | |
| `leaf_witness` | which of two lines of a leaf takes it (S15) | |
| `device_group` | who gets into a user's device group (S7, S14) | `UNANCHORED`: a login takes any line's answer; `LET_BACK_BY_KEY`: after a recovery a device is let back in on the signature of a key the recovery replaced (the code before the S11 fix) |
| `composed` | what a thief reaches with each key, across the layers | `UNGUARDED_ROOM`, `UNGUARDED_KEY`: the checks on who a room is given to and who a leaf key is taken from are off (the code as it was); `LET_BACK_BY_KEY`: as for `device_group`; `CORE`: the sharing rules are left out, for lemmas that only look for a run of the device group |
| `saved_rooms` | who reads a saved room, whose key a recovering device opens (R5, R6) | `UNLINED`: the wrap's line is not asked (the code before the R6 fix) |
| `event_authorship` | who wrote an event (E1, E2, E3, E6, E7) | |
| `group_entry` | whose leaf gets into a room's group (G6) | `UNNAMED`: a joiner asks of a tree only that each leaf verify, as the code was |

## Running

    tamarin-prover --prove=<lemma> <file>.spthy [-DFLAG]

One lemma at a time. Every lemma that is decided is decided in under
half a minute; one that runs longer is stuck (or is false, and Tamarin
is looking for a proof that is not there), and the model wants
restructuring, not more time. The ways that have worked: smaller
`[reuse]` lemmas a step at a time, `hide_lemma` to keep unrelated ones
out of a proof, `[-]` on a premise that loops, and pinning the shape of
a trace that should exist.

A finding goes to [`../KNOWN_ISSUES.md`](../KNOWN_ISSUES.md), the
row's status in `INVARIANTS.md`, and `THREAT_MODEL.md`.
