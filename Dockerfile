# syntax=docker/dockerfile:1
FROM rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY benches ./benches
RUN cargo build --release --bin logpipe

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/logpipe /usr/local/bin/logpipe
ENTRYPOINT ["/usr/local/bin/logpipe"]
CMD ["run", "--config", "/etc/logpipe/logpipe.yaml"]
