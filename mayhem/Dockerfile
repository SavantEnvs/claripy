# syntax=docker/dockerfile:1.7
#
# Commit image for claripy (pure Python + z3 wheel). Built on the org base; Python dependencies are
# installed system-wide under /usr/local at image build (cached in the image, so mayhem/build.sh and
# the PATCH re-run need no network). claripy itself is NOT pip-installed: the harnesses and tests import
# it from the /mayhem source tree, so edits to the source take effect on rebuild.
FROM ghcr.io/savantenvs/base:20261023

ARG COMMIT
ARG REPO_URL
ARG SOURCE_DATE_EPOCH
ARG SANITIZER_FLAGS
ARG COVERAGE_FLAGS=
ARG MAYHEM_JOBS=

USER root
# Versions pinned: z3 as upstream's pyproject requires; atheris/pytest/cachetools to the current releases.
RUN pip install --no-cache-dir --break-system-packages \
      atheris==3.1.0 z3-solver==4.13.0.0 cachetools==8.0.5 pytest==9.2.0

USER mayhem
WORKDIR /mayhem
COPY --chown=2000:2000 . /mayhem

RUN bash mayhem/build.sh

RUN if [ -f mayhem/test.sh ]; then bash mayhem/test.sh; else echo "no mayhem/test.sh"; fi

LABEL org.opencontainers.image.source="${REPO_URL}" \
      org.opencontainers.image.revision="${COMMIT}" \
      rlenv.tier="commit" \
      rlenv.source_date_epoch="${SOURCE_DATE_EPOCH}" \
      rlenv.user="mayhem"

USER mayhem
WORKDIR /mayhem
