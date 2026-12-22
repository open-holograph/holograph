FROM rust:1.85-slim AS builder

WORKDIR /build
COPY Cargo.toml ./
COPY src ./src
COPY static ./static

RUN cargo build --release

FROM debian:bookworm-slim
RUN apt-get update -qq && apt-get install -y -qq git ca-certificates && rm -rf /var/lib/apt/lists/*

COPY --from=builder /build/target/release/git-holograph /usr/local/bin/git-holograph

ENV REPO_DIR=/data/repo
EXPOSE 8000

CMD ["git-holograph", "serve", "--host", "0.0.0.0", "--port", "8000"]
