# Build stage: pass WHITEBOX_KEYIN at build for session auth key
# e.g. docker build --build-arg WHITEBOX_KEYIN=123123 -t whitebox .
ARG WHITEBOX_KEYIN=whitebox-default-keyin
FROM rust:1.75-bookworm AS builder
WORKDIR /app
ARG WHITEBOX_KEYIN
ENV WHITEBOX_KEYIN=${WHITEBOX_KEYIN}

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
