# A minimal image for running the watch on any container host.
# Rebuild it periodically (monthly is reasonable) so the Python base picks up security fixes;
# the image does not update itself.
FROM python:3.12-slim

RUN useradd --create-home --uid 10001 watch
WORKDIR /app
COPY domainwatch/ domainwatch/
USER watch
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    DW_STATE=file:/state/state.json \
    DW_ALERT=log

# Mount your config at /config/config.toml and a writable /state. Secrets come from the
# container's environment (your host's secret store), never from the image.
ENTRYPOINT ["python", "-m", "domainwatch"]
CMD ["run", "--config", "/config/config.toml"]
