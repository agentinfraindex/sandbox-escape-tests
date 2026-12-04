FROM python:3.12.12-slim-bookworm@sha256:593bd06efe90efa80dc4eee3948be7c0fde4134606dd40d8dd8dbcade98e669c
RUN groupadd --gid 1000 sandbox && useradd --uid 1000 --gid 1000 --create-home sandbox \
    && mkdir /workspace && chown sandbox:sandbox /workspace
COPY probe/boundary_probe.py /usr/local/lib/aii/boundary_probe.py
USER sandbox
WORKDIR /workspace
CMD ["sleep", "infinity"]
