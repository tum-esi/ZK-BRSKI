# Tamarin 1.12.0 with the models of this directory. Maude comes from Debian 13 (3.4;
# Debian 12 has 3.2, which Tamarin rejects).
#
#   docker build -t zkbrski-tamarin .
#
# Batch: runs ./run.sh on the files in this directory, logs land in ./logs.
# Add -e TIMEOUT=48h to change the per-model limit, or append model names
# (e.g. ... zkbrski-tamarin ./run.sh ZK_BRSKI) to run only those.
#   nohup docker run --rm -v "$PWD:/workspace" zkbrski-tamarin > run.out 2>&1 &
# (No --user: under rootless Docker it maps to a foreign uid and cannot write ./logs.
#  Under rootful Docker the logs are then owned by root: sudo chown -R $USER logs.)
#
# Interactive web UI on http://localhost:3001:
#   docker run --rm -it -p 3001:3001 zkbrski-tamarin \
#     tamarin-prover interactive . --interface='*4' --derivcheck-timeout=300 -s=3
FROM debian:13

ARG TAMARIN_VERSION=1.12.0
# Tamarin prints Unicode (e.g. ∀) and crashes without a UTF-8 locale.
ENV LANG=C.UTF-8

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl maude graphviz \
    && rm -rf /var/lib/apt/lists/* \
    && curl -fsSL "https://github.com/tamarin-prover/tamarin-prover/releases/download/${TAMARIN_VERSION}/tamarin-prover-${TAMARIN_VERSION}-linux64-ubuntu.tar.gz" \
       | tar -xz -C /usr/local/bin

WORKDIR /workspace
COPY *.spthy run.sh ./
# logs/ must be writable when the container runs as the host user (--user).
RUN mkdir -p logs && chmod 777 logs

EXPOSE 3001
CMD ["./run.sh"]
