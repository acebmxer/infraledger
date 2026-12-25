# InfraLedger container image: one image for the web, worker and setup containers.
#
# Two stages: dependencies are installed into a virtualenv in the build stage
# and only that virtualenv is copied forward. The runtime image carries no
# pip, setuptools or wheel, so nothing in it can install packages, and pip's
# vendored bundle stays out of vulnerability scans.
FROM python:3.15-slim AS build

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /srv/infraledger

# Built at the path it occupies at runtime, so shebangs and the recorded
# prefix stay correct after the copy.
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

# Dependencies first: this layer is rebuilt only when pyproject.toml changes.
COPY pyproject.toml README.md LICENSE ./
COPY app/__init__.py ./app/
RUN pip install --no-cache-dir .
RUN pip uninstall --yes pip


FROM python:3.15-slim

# Debian's security point-release fixes for the base OS packages, on every
# build rather than whenever Docker Hub refreshes the slim tag.
# Then what WeasyPrint lays out the text of a PDF with, and fonts for it: Open Sans
# for most of it, the other two for the writing systems it lacks.
RUN apt-get update && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends \
        libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0 \
        fonts-open-sans fonts-dejavu-core fonts-droid-fallback \
    && rm -rf /var/lib/apt/lists/*

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PATH="/opt/venv/bin:$PATH"

WORKDIR /srv/infraledger

# The base image's own pip goes too: nothing installs at runtime.
RUN rm -rf /usr/local/lib/python3*/site-packages/pip \
           /usr/local/lib/python3*/site-packages/pip-*.dist-info \
           /usr/local/bin/pip /usr/local/bin/pip3 /usr/local/bin/pip3.*

COPY --from=build /opt/venv /opt/venv
COPY app/ ./app/

# Non-root throughout. The two folders are where the volumes go; a new volume
# takes over their owner, so the setup container can write its secrets there.
RUN useradd --system --uid 10001 infraledger \
    && mkdir /keys /dbpass \
    && chown infraledger:infraledger /keys /dbpass \
    && chmod 700 /keys
USER infraledger

# The name of a published version (0.2.0, or 0.2.0-beta.1), given by release.yml and beta.yml.
# Only so can a beta tell that it is older than its release. Empty in every other build.
ARG INFRALEDGER_VERSION=""
ENV INFRALEDGER_VERSION=$INFRALEDGER_VERSION

EXPOSE 8443

CMD ["python", "-m", "app.serve"]
