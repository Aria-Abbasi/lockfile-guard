FROM python:3.12.4-slim-bookworm AS builder

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /build
COPY pyproject.toml README.md LICENSE ./
COPY lockfile_guard ./lockfile_guard
RUN python -m pip install --prefix=/opt/guard .

FROM python:3.12.4-slim-bookworm AS runtime

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PATH="/opt/guard/bin:/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin" \
    PYTHONPATH="/opt/guard/lib/python3.12/site-packages"

COPY --from=builder /opt/guard /opt/guard

WORKDIR /work
ENTRYPOINT ["lockfile-guard"]
CMD ["scan", "--help"]
