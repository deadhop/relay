# Releasing the relay

The status page footer and the relay information document (NIP-11) both show the version in
`Cargo.toml`. Two builds that behave differently must never show the same version, so each release
follows the three steps below.

First, every pull request that changes what the relay ships raises the version. "Shipped" means
`src/`, `assets/`, `Cargo.toml`, `Cargo.lock` or the `Dockerfile`. Change `version` in
`Cargo.toml`, then run `cargo update -p deadhop-relay` so `Cargo.lock` matches. A patch release
(`0.2.0` → `0.2.1`) is for fixes that ask nothing of clients or operators. A minor release
(`0.2.0` → `0.3.0`) brings new behaviour, new settings, or a change in what the relay accepts or
delivers. A major release, after 1.0, breaks existing clients or settings.

CI's `version` job runs `scripts/version-check.sh` against the base branch and fails the pull
request otherwise. Run it yourself with `just version-check`.

Second, after the pull request merges, tag the merge commit with the same version:

```sh
git checkout main && git pull --ff-only
git tag -a vX.Y.Z -m "deadhop relay X.Y.Z" && git push origin vX.Y.Z
```

`release.yml` checks that the tag equals `Cargo.toml` and is on `main`, builds the image for amd64
and arm64, and publishes it as `ghcr.io/deadhop/relay` tagged `X.Y.Z` and `X.Y`. Then it makes a
GitHub Release that starts with the image pinned by digest (`image: …`), followed by the notes
since the last tag.

Third, deploy the tag. A deployment should name a `vX.Y.Z` tag rather than a bare commit. Once it
is running, the version in the footer of the status page and in NIP-11
(`curl -H 'Accept: application/nostr+json' https://<your relay>`) should equal that tag.
