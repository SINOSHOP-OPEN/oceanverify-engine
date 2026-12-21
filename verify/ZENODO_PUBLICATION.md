# Publishing the second preservation mirror on Zenodo

Internet Archive holds the anchor bytes and answers today. One mirror is a path
of retrieval, not a preservation. The missing piece is a second operator domain.
Zenodo is operated by CERN and can hold the raw anchor bytes together with the
offline proof package under a versioned record with a DOI. It is a preservation
domain, **not** a witness of the transparency log.

Publishing a record needs an authorised Zenodo account held by the publisher.
Reading and verifying the record needs no account, no credential and no
installed dependency. This project does not create an account, does not ask a
reader for one and does not write a reader's verification for them.

## What to upload

The preparation tool assembles a package outside the two repositories, so that
the anchor bytes stay outside the archive that they describe:

```bash
python tools/build_zenodo_submission.py --anchor <path-of-the-anchor-bytes>
```

The tool writes, to `../zenodo-submission` by default:

- `anchor-bytes.txt` — the anchor bytes, copied byte for byte;
- `bundle/` — the files of the offline proof package;
- `MANIFEST.json` — every file, its size and its SHA-256;
- `README.txt` — how a reader verifies the download.

Check the package before uploading:

```bash
python tools/build_zenodo_submission.py --check --out ../zenodo-submission
```

## Publishing

1. Sign in to Zenodo with the publisher's own account.
2. Create a new deposit, upload every file of the package and publish it, so
   that the record receives a DOI and becomes immutable.
3. Write the record id or the DOI, the version and the date into
   `reports/release/preservation-mirrors.json`, under `zenodo_candidate`, and
   change `publication_status` to `PUBLISHED`. The file must carry the address
   of each uploaded file's SHA-256 as recorded in `MANIFEST.json`.
4. Rebuild the publication manifests and the release anchor, then rerun the
   two-repository publication checks, because the record has changed.
5. Verify from the outside, with no credential:

```bash
python tools/verify_zenodo_mirror.py --check-mirrors
```

The tool fetches the files as bytes, decompresses a transfer encoding if one was
used, computes the SHA-256 of the original bytes and compares them with the
subject digest and with the bytes held by the first mirror. It never decodes the
body as text and never writes a decoded copy back. A previously recorded mistake
in this project came from reading a body as text and letting the platform
normalise the line endings.

## What the result means

- `ZENODO_MIRROR=MATCH` means that the second operator domain serves the bytes
  that the record says it serves and that they equal the first mirror's bytes.
- `PRESERVATION_COMPLETENESS=MATCH` additionally requires both mirrors to be
  reachable and to agree. Until the Zenodo record exists, both stay
  `INDETERMINATE`.
- A Zenodo DOI does not create an independent observer of the log. The witness
  status stays `NO_INDEPENDENT_WITNESS_AVAILABLE`.
- A retention policy that answers today is not a guarantee of future retrieval.
  Each mirror keeps the time of its last successful retrieval and its last
  verification. Those timestamps have to be refreshed by a new retrieval.

## What this does not claim

No engineering validity, physical safety or regulatory compliance is decided
here. The publisher identity is not judged. The status words remain
`MATCH / MISMATCH / INDETERMINATE / BLOCKED`, never `PASS`.
