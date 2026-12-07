# deadhop relay: lints, tests with enforced 100% coverage, and the release build
check:
    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo llvm-cov --all-targets --fail-under-lines 100 --fail-under-functions 100
    cargo build --release --locked

# Fails if what the relay ships changed since BASE without a higher version (RELEASING.md)
version-check base="origin/main":
    scripts/version-check.sh {{base}}

# Load and flood benchmark (about 4 minutes) in a Linux container limited to
# 2 CPUs and 1 GiB, never on the host: the floods can exhaust a desktop's network buffers.
# Results in bench/results/<date>/.
bench:
    docker volume create dhr-bench-target >/dev/null
    docker run --rm -v "$PWD:/src" -v dhr-bench-target:/target -w /src rust:1.99 sh -c 'CARGO_TARGET_DIR=/target/relay cargo build --release --locked && cd bench && CARGO_TARGET_DIR=/target/bench cargo build --release'
    docker run --rm --cpus 2 --memory 1g --ulimit nofile=65536:65536 -v "$PWD:/src" -v dhr-bench-target:/target -w /src -e RELAY=/target/relay/release/deadhop-relay -e BENCH=/target/bench/release/deadhop-relay-bench rust:1.99 bench/run.sh
    node bench/summary.mjs bench/results/$(date +%F)

# Saturation runs (deadhop/relay#8): this checkout against the relay built from tag
# `before`, each with 600 sockets held against MAX_CONNECTIONS=512, in the same limited
# container as `bench`. Results in bench/results/<date>/saturate-*.json.
saturate before="v0.3.1":
    -git worktree remove --force target/before-src
    git worktree add --detach target/before-src {{before}}
    docker volume create dhr-bench-target >/dev/null
    docker run --rm -v "$PWD:/src" -v dhr-bench-target:/target -w /src rust:1.99 sh -c 'CARGO_TARGET_DIR=/target/relay cargo build --release --locked && cd /src/target/before-src && CARGO_TARGET_DIR=/target/before cargo build --release --locked && cd /src/bench && CARGO_TARGET_DIR=/target/bench cargo build --release'
    git worktree remove --force target/before-src
    docker run --rm --cpus 2 --memory 1g --ulimit nofile=65536:65536 -v "$PWD:/src" -v dhr-bench-target:/target -w /src -e RELAY=/target/before/release/deadhop-relay -e BENCH=/target/bench/release/deadhop-relay-bench rust:1.99 bench/saturate.sh $(date +%F) before
    docker run --rm --cpus 2 --memory 1g --ulimit nofile=65536:65536 -v "$PWD:/src" -v dhr-bench-target:/target -w /src -e RELAY=/target/relay/release/deadhop-relay -e BENCH=/target/bench/release/deadhop-relay-bench rust:1.99 bench/saturate.sh $(date +%F) after
