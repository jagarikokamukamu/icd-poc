FROM docker.io/library/ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    UV_PROJECT_ENVIRONMENT=/opt/venv \
    UV_LINK_MODE=copy \
    PATH="/opt/venv/bin:${PATH}"

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    git \
    build-essential \
    cmake \
    ninja-build \
    pkg-config \
    clang-18 \
    lld-18 \
    llvm-18 \
    libclang-rt-18-dev \
    libgtest-dev \
    tshark \
    tcpdump \
    iproute2 \
    python3 \
    python3-venv \
    python3-dev \
    && rm -rf /var/lib/apt/lists/*

RUN update-alternatives --install /usr/bin/clang clang /usr/bin/clang-18 100 \
    && update-alternatives --install /usr/bin/clang++ clang++ /usr/bin/clang++-18 100 \
    && update-alternatives --install /usr/bin/llvm-symbolizer llvm-symbolizer /usr/bin/llvm-symbolizer-18 100 \
    && update-alternatives --install /usr/bin/ld.lld ld.lld /usr/bin/ld.lld-18 100

RUN if ! ls /usr/lib/*/libgtest.a >/dev/null 2>&1; then \
        cmake -S /usr/src/googletest -B /tmp/gtest-build -G Ninja -DCMAKE_BUILD_TYPE=Release && \
        cmake --build /tmp/gtest-build && \
        cmake --install /tmp/gtest-build && \
        rm -rf /tmp/gtest-build; \
    fi

COPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /usr/local/bin/

RUN uv venv /opt/venv && \
    uv pip install --python /opt/venv/bin/python \
        hatchling \
        "pydantic>=2.7.0" \
        "pyyaml>=6.0.1" \
        "jinja2>=3.1.4" \
        "pytest>=8.2.0" \
        "zensical>=0.0.15"

WORKDIR /workspace
