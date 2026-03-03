# Build stage
FROM rust:1.75-bookworm AS builder
WORKDIR /app

COPY Cargo.toml Cargo.lock* build.rs ./
COPY src ./src
COPY include ./include

RUN cargo build --release --bin whitebox

# Runtime stage
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/whitebox /usr/local/bin/whitebox
EXPOSE 14443
ENTRYPOINT ["whitebox"]
CMD ["--host", "0.0.0.0:14443"]
