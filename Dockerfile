# syntax=docker/dockerfile:1
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
#
# The Linux unit suite. There is no container demo, so this is the only stage
# and `docker build .` runs the tests as well.
#   docker build --target test .
# The macOS job stays `swift test` on macos-15. The Apple-only types do not compile here.

FROM swift:6.1-noble AS test
WORKDIR /src
COPY . .
RUN swift test
