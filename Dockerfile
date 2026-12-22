FROM node:22-bookworm-slim AS node
FROM --platform=$BUILDPLATFORM python:3.13-slim-bookworm AS deps
ARG TARGETARCH
RUN case "$TARGETARCH" in amd64) arch=x86_64 ;; arm64) arch=aarch64 ;; *) exit 1 ;; esac && \
    pip install --no-cache-dir --only-binary=:all: --target=/deps \
      --platform manylinux_2_34_$arch --platform manylinux_2_28_$arch --platform manylinux2014_$arch --platform manylinux_2_17_$arch \
      'gunicorn==26.2.0' 'pyotp==2.12.5' 'cryptography==51.0.1' && mkdir /empty
FROM python:3.13-slim-bookworm
ARG KIVO_VERSION=49.3
ENV KIVO_BUILD_VERSION=$KIVO_VERSION
LABEL org.opencontainers.image.version=$KIVO_VERSION
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=deps /deps /deps
COPY --from=deps --chown=10001:10001 /empty/ /data/
WORKDIR /app
COPY --from=deps --chown=10001:10001 /empty/ /backups/
COPY cloud.py updates.py backups.py factors.py auth.cjs opaque.cjs ./
USER 10001:10001
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/deps
CMD ["sh","-ec","umask 077 && python cloud.py init && exec python -m gunicorn --bind 0.0.0.0:8080 --workers 2 --timeout 90 --worker-tmp-dir /tmp cloud:app"]
