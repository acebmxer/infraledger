# InfraLedger container image: one image for the web, worker and setup containers.
#
# Two stages: dependencies are installed into a virtualenv in the build stage
# and only that virtualenv is copied forward. The runtime image carries no
# pip, uv or setuptools, so nothing in it can install packages.
#
# The images are named with their digest and the packages come from uv.lock, so
# a build gets what was tested and nothing newer. Dependabot updates both.
FROM ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f AS uv

FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a AS build

COPY --from=uv /uv /usr/local/bin/uv

# The virtualenv is made at the path it occupies at runtime, so shebangs and the
# recorded prefix stay correct after the copy. Compiled here, because the
# containers run on a read-only file system.
ENV UV_PROJECT_ENVIRONMENT=/opt/venv \
    UV_PYTHON_DOWNLOADS=never \
    UV_COMPILE_BYTECODE=1 \
    UV_NO_CACHE=1

WORKDIR /srv/infraledger

# The two packages for Kerberos come as source code only, so they are compiled here.
RUN apt-get update \
    && apt-get install -y --no-install-recommends gcc libc6-dev libkrb5-dev \
    && rm -rf /var/lib/apt/lists/*

# Dependencies first: this layer is rebuilt only when one of these files changes.
# uv checks every download against its hash in uv.lock, and stops when uv.lock does
# not fit pyproject.toml. The first step brings everything that is ready to use, with
# setuptools and Cython, also from uv.lock. With those, the second compiles the two
# packages and installs InfraLedger itself, and takes both tools out again.
COPY pyproject.toml uv.lock README.md LICENSE ./
COPY app/__init__.py ./app/
RUN uv sync --locked --no-build --no-install-project --group build \
        --no-install-package gssapi --no-install-package krb5 \
    && CFLAGS=-g0 LDFLAGS=-s uv sync --locked --no-editable --no-build-isolation


FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a

# Debian's security point-release fixes for the base OS packages, on every
# build rather than whenever the digest above moves.
# Then the Kerberos library, and what WeasyPrint lays out the text of a PDF with, and
# fonts for it: Open Sans for most of it, the other two for the writing systems it lacks.
RUN apt-get update && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends \
        libgssapi-krb5-2 \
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

# Non-root throughout. The folders are where the volumes go; a new volume takes
# over their owner, so the setup container can write its secrets there.
RUN useradd --system --uid 10001 infraledger \
    && mkdir /keys /dbpass /apppass /cert \
    && chown infraledger:infraledger /keys /dbpass /apppass /cert \
    && chmod 700 /keys /apppass /cert
USER infraledger

# The name of a published version (0.2.0, or 0.2.0-beta.1), given by release.yml and beta.yml.
# Only so can a beta tell that it is older than its release. Empty in every other build.
ARG INFRALEDGER_VERSION=""
ENV INFRALEDGER_VERSION=$INFRALEDGER_VERSION

EXPOSE 8443

CMD ["python", "-m", "app.serve"]
