# zk-BRSKI: roles, benchmark and the zkrsa helper in one image.
#
#   docker build -t zkbrski .
#   docker run --rm -v "$PWD/out:/work" --user "$(id -u):$(id -g)" zkbrski bench provision
#
# See README.md, section Docker.

# --- zkrsa: Rust + cpsnarks-set (GMP is compiled from source, needs m4) ---
FROM rust:1.97-bookworm AS zkrsa
RUN apt-get update && apt-get install -y --no-install-recommends m4 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY zkrsa/Cargo.toml zkrsa/Cargo.lock ./
COPY zkrsa/src ./src
# --locked: the lockfile pins arkworks; a re-resolve pulls versions that do not build.
RUN cargo build --release --locked

# --- Go: zkbrski (roles, pki) and bench, static binaries ---
FROM golang:1.26-bookworm AS gobuild
# go.mod asks for go 1.26.8; the image may ship an older 1.26.x and sets
# GOTOOLCHAIN=local, which would refuse to build. auto fetches the right one.
ENV GOTOOLCHAIN=auto CGO_ENABLED=0
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN go build -o /out/zkbrski ./cmd/zkbrski && go build -o /out/bench ./bench

# --- runtime ---
FROM debian:bookworm-slim
COPY --from=zkrsa /src/target/release/zkrsa /usr/local/bin/zkrsa
COPY --from=gobuild /out/zkbrski /out/bench /usr/local/bin/
ENV ZKRSA=/usr/local/bin/zkrsa
# Everything a run writes (prov/, keystores/, results*.csv) lands here: mount it.
WORKDIR /work
CMD ["zkbrski"]
