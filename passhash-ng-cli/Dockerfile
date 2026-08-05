FROM rust:1.93-alpine3.21 AS build

RUN apk add --no-cache musl-dev build-base pkgconfig

WORKDIR /src

# Cache deps
COPY Cargo.toml Cargo.lock ./
COPY src ./src

RUN cargo build --release --target x86_64-unknown-linux-musl

FROM scratch
COPY --from=build /src/target/x86_64-unknown-linux-musl/release/passhash-ng /passhash-ng

