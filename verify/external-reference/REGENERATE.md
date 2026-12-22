# Rebuilding the external reference vectors

This directory freezes vectors produced by an implementation maintained
outside this project. An earlier record said the generator was a one-off
program kept outside the repository and that only its output was published.
That let a reader see the result but not rebuild it from source. This note
closes that gap: the generator source is now published here and the inputs,
process and outputs are named so a third party can rebuild the same file
without asking the publisher for anything.

This is the generation side of an external reference. It is not the reader's
reproducer. The reproducer that checks a package still uses only the Python
standard library, installs nothing and reads no credential. Rebuilding these
vectors is a separate, optional step that needs the Go toolchain and the
module archive; the published vectors are checked offline by the repository's
own tests.

## The five provenance items

| item | value |
| --- | --- |
| external implementation identity | `github.com/transparency-dev/merkle` v0.0.2, commit `036047b5d2f7faf3b1ee643d391e60fe5b1defcf`, Apache-2.0 |
| source integrity | module archive SHA-256 `bff8072eb052d166df4f8f3d144451ca83b98f1c0382995167008c44abc383fd` |
| input definition | leaves are the ASCII bytes `oceanverify-rfc6962-vector/leaf/<index>` for index 0..63; tree sizes 1..64; proof pairs as listed in `vecgen-main.go` |
| generation process | `vecgen-main.go` appends each leaf through `testonly.Tree`, takes `ConsistencyProof(first,last)` and `HashAt`, and requires `proof.VerifyConsistency` to accept every proof before writing it |
| output integrity | `reference-vectors.json` SHA-256 `8a3a0ae72a3945acf4735606237fe4f2d3eaf8708d561aa989a483ae3db35e70` |

## Rebuild steps

1. Obtain the Go toolchain (the recorded build used go1.27.5 windows/amd64).
2. Obtain the module archive from the address in `provenance.json` and verify
   its SHA-256 against the value above.
3. Unpack the archive. Create a module directory containing the published
   `vecgen-main.go` and a `go.mod` that requires
   `github.com/transparency-dev/merkle v0.0.2`, with a local `replace`
   directive pointing at the unpacked archive directory so no network is
   needed at build time.
4. Run `go run .` and capture standard output. The program verifies every
   proof with the external implementation's own verifier before emitting it.
5. Compare the emitted `vectors` with those in `reference-vectors.json`.
   Every one of the 21 proof pairs and the equal-size case must agree on
   `first_size`, `last_size`, `old_root`, `new_root` and `proof` byte for byte.

The generator writes a compact intermediate JSON. The frozen
`reference-vectors.json` is the reader-facing form of the same vectors, with
the schema, boundary text and correction history added around them. The
comparison is on the vector fields, not on the envelope.

## Correction history is kept, not overwritten

An earlier published internal generator applied the RFC 6962 leaf hash twice.
The wrong eight-leaf root was
`c4b9f7787f572a73e33e85384790d38fe08670c63e4ab07c81da3e43a5eda748`; the
correct root from the external implementation is
`ab195b459e31864cf590650aa3f6198b69127cff35223c3f6969d2596a48d89d`.
The correction is recorded permanently in `verify/rfc6962-reference-vectors.json`
under `corrections` and in `provenance.json` under `note`. The old wrong value
is retained as history and is not silently replaced, so a reader can trace
both the error and its fix.

## What this does not claim

The implementation is maintained outside this project and shares no Merkle
code with the repository's checker. That is code independence, not an audit.
No third party has audited the implementation, the vectors, or this
repository, and the publisher does not claim one has. These vectors are a
statement about what the standard requires of a proof, not about any log,
publisher, entry or engineering property.
