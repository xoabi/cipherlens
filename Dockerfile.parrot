FROM parrotsec/core

ARG DEBIAN_FRONTEND=noninteractive
SHELL ["/bin/bash", "-c"]

# Parrot mirrors can be flaky (404s). Use direct CDN to avoid broken mirror redirects.
RUN echo 'Acquire::Retries "4";' > /etc/apt/apt.conf.d/80-retries && \
    sed -i 's|https://deb.parrot.sh/parrot |https://deb.parrot.sh/direct/parrot/ |g' /etc/apt/sources.list.d/parrot.list && \
    apt update && apt full-upgrade -y && \
    apt install -y python3 python3-pip python3-venv && \
    python3 -m venv /opt/cipherlens_venv && \
    source /opt/cipherlens_venv/bin/activate && \
    python3 -m pip install -U setuptools pip && \
    useradd -m -s /bin/bash cipherlens && \
    mkdir -p /opt

COPY --chown=cipherlens:cipherlens . /opt/cipherlens/

RUN source /opt/cipherlens_venv/bin/activate && \
    cd /opt/cipherlens && pip3 install --no-cache-dir -e .[dev] && \
    cipherlens-install-deps && \
    echo "source /opt/cipherlens_venv/bin/activate" >> /home/cipherlens/.bashrc && \
    chown -R cipherlens:cipherlens /opt/cipherlens_venv

WORKDIR /home/cipherlens
USER cipherlens
