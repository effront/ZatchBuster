FROM alpine:3.21 AS build
RUN apk add --no-cache curl xz
ARG TARGETARCH
ARG ZIG_VERSION=0.14.1
RUN case "$TARGETARCH" in \
      amd64) ZIG_ARCH=x86_64 ;; \
      arm64) ZIG_ARCH=aarch64 ;; \
      *) echo "unsupported: $TARGETARCH" && exit 1 ;; \
    esac && \
    curl -fsSL "https://ziglang.org/download/${ZIG_VERSION}/zig-${ZIG_ARCH}-linux-${ZIG_VERSION}.tar.xz" \
      -o /tmp/zig.tar.xz && \
    mkdir -p /opt/zig && \
    tar xJf /tmp/zig.tar.xz --strip-components=1 -C /opt/zig && \
    rm /tmp/zig.tar.xz
ENV PATH="/opt/zig:${PATH}"
WORKDIR /src
COPY build.zig ./
COPY src/ src/
RUN zig build -Doptimize=ReleaseSafe

FROM scratch
COPY --from=build /etc/passwd /etc/passwd
COPY --from=build /src/zig-out/bin/zb /zb
USER nobody
ENTRYPOINT ["/zb"]
