FROM alpine:3.21 AS build
RUN apk add --no-cache curl xz
ARG TARGETARCH
RUN case "$TARGETARCH" in \
      amd64) ZIG_ARCH=x86_64 ;; \
      arm64) ZIG_ARCH=aarch64 ;; \
      *) echo "unsupported: $TARGETARCH" && exit 1 ;; \
    esac && \
    curl -fsSL "https://ziglang.org/download/0.14.1/zig-linux-${ZIG_ARCH}-0.14.1.tar.xz" \
      | tar xJ --strip-components=1 -C /usr/local
WORKDIR /src
COPY build.zig ./
COPY src/ src/
RUN zig build -Doptimize=ReleaseSafe

FROM scratch
COPY --from=build /etc/passwd /etc/passwd
COPY --from=build /src/zig-out/bin/zb /zb
USER nobody
ENTRYPOINT ["/zb"]
