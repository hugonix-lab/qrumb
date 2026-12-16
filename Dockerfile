# Official Docker image, from a mirror that does not depend on Docker Hub.
FROM public.ecr.aws/docker/library/rust:1-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
COPY templates templates
RUN cargo build --release --locked && mkdir /data

FROM scratch
COPY --from=build /src/target/release/qrumb /qrumb
# A new volume copies this ownership, so the unprivileged user can write to it.
COPY --from=build --chown=65532:65532 /data /data
USER 65532:65532
ENV DATABASE_PATH=/data/qrumb.db
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --start-interval=1s CMD ["/qrumb", "healthcheck"]
ENTRYPOINT ["/qrumb"]
