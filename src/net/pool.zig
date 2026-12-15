const std = @import("std");
const posix = std.posix;
const net = std.net;
const mem = std.mem;
const Allocator = mem.Allocator;
const tls_mod = @import("tls.zig");

const DEFAULT_MAX_SLOTS: u16 = 256;

pub const SlotState = enum(u8) {
    free,
    connected,
    busy,
};

pub const Slot = struct {
    stream: ?posix.socket_t,
    tls_stream: ?*tls_mod.TlsStream = null,
    state: SlotState,
    requests_on_conn: u16,
    index: u16,
};

pub const PoolConfig = struct {
    max_slots: u16 = DEFAULT_MAX_SLOTS,
    target_host: []const u8,
    target_port: u16,
    use_tls: bool = false,
    insecure: bool = true,
    timeout_ms: u32 = 5000,
    proxy: []const u8 = "",
};

pub const ConnPool = struct {
    slots: []Slot,
    free_stack: []u16,
    free_count: u32,
    config: PoolConfig,
    resolved_addr: net.Address,
    proxy_addr: ?net.Address = null,
    allocator: Allocator,
    ca_bundle: ?tls_mod.CaBundle = null,

    pub const InitError = error{
        OutOfMemory,
        AddressResolutionFailed,
    };

    pub fn init(allocator: Allocator, config: PoolConfig) InitError!ConnPool {
        const addr = resolveAddress(allocator, config.target_host, config.target_port) catch
            return InitError.AddressResolutionFailed;

        var proxy_addr: ?net.Address = null;
        if (config.proxy.len > 0) {
            const parsed = parseProxyUrl(config.proxy);
            proxy_addr = resolveAddress(allocator, parsed.host, parsed.port) catch
                return InitError.AddressResolutionFailed;
        }

        const slots = allocator.alloc(Slot, config.max_slots) catch return InitError.OutOfMemory;
        const free_stack = allocator.alloc(u16, config.max_slots) catch {
            allocator.free(slots);
            return InitError.OutOfMemory;
        };

        for (0..config.max_slots) |i| {
            const idx: u16 = @intCast(i);
            slots[i] = .{
                .stream = null,
                .tls_stream = null,
                .state = .free,
                .requests_on_conn = 0,
                .index = idx,
            };
            free_stack[i] = idx;
        }

        var ca_bundle: ?tls_mod.CaBundle = null;
        if (config.use_tls and !config.insecure) {
            ca_bundle = tls_mod.CaBundle.initSystem(allocator) catch null;
        }

        return .{
            .slots = slots,
            .free_stack = free_stack,
            .free_count = config.max_slots,
            .config = config,
            .resolved_addr = addr,
            .proxy_addr = proxy_addr,
            .allocator = allocator,
            .ca_bundle = ca_bundle,
        };
    }

    pub fn deinit(self: *ConnPool) void {
        for (self.slots) |*slot| {
            if (slot.tls_stream) |tls_s| {
                tls_s.close();
                self.allocator.destroy(tls_s);
                slot.tls_stream = null;
                slot.stream = null;
            } else if (slot.stream) |fd| {
                posix.close(fd);
                slot.stream = null;
            }
        }
        if (self.ca_bundle) |*ca| {
            ca.deinit(self.allocator);
        }
        self.allocator.free(self.slots);
        self.allocator.free(self.free_stack);
    }

    pub fn acquire(self: *ConnPool) ?*Slot {
        if (self.free_count == 0) return null;
        self.free_count -= 1;
        const idx = self.free_stack[self.free_count];
        const slot = &self.slots[idx];
        slot.state = .busy;
        return slot;
    }

    pub fn release(self: *ConnPool, slot: *Slot) void {
        if (slot.stream != null and slot.state != .free) {
            slot.state = .connected;
        } else {
            slot.state = .free;
        }
        self.free_stack[self.free_count] = slot.index;
        self.free_count += 1;
    }

    pub fn connect(self: *ConnPool, slot: *Slot) !void {
        if (slot.tls_stream) |old_tls| {
            old_tls.close();
            self.allocator.destroy(old_tls);
            slot.tls_stream = null;
            slot.stream = null;
        } else if (slot.stream) |old_fd| {
            posix.close(old_fd);
            slot.stream = null;
        }

        const connect_addr = self.proxy_addr orelse self.resolved_addr;

        const sock = try posix.socket(
            connect_addr.any.family,
            posix.SOCK.STREAM | posix.SOCK.CLOEXEC,
            posix.IPPROTO.TCP,
        );
        errdefer posix.close(sock);

        setSocketTimeout(sock, self.config.timeout_ms);
        setTcpNodelay(sock);

        try posix.connect(sock, &connect_addr.any, connect_addr.getOsSockLen());

        if (self.proxy_addr != null) {
            try self.proxyConnect(sock);
        }

        if (self.config.use_tls) {
            const tcp_stream = net.Stream{ .handle = sock };
            const tls_ptr = try self.allocator.create(tls_mod.TlsStream);
            errdefer self.allocator.destroy(tls_ptr);

            const ca_ptr: ?*const tls_mod.CaBundle = if (self.ca_bundle) |*ca| ca else null;
            tls_ptr.* = if (self.config.insecure)
                try tls_mod.connectInsecure(tcp_stream)
            else
                try tls_mod.connect(tcp_stream, self.config.target_host, ca_ptr);

            slot.tls_stream = tls_ptr;
        }

        slot.stream = sock;
        slot.state = .connected;
        slot.requests_on_conn = 0;
    }

    fn proxyConnect(self: *ConnPool, sock: posix.socket_t) !void {
        var buf: [512]u8 = undefined;
        const req = std.fmt.bufPrint(&buf, "CONNECT {s}:{d} HTTP/1.1\r\nHost: {s}:{d}\r\n\r\n", .{
            self.config.target_host,
            self.config.target_port,
            self.config.target_host,
            self.config.target_port,
        }) catch return error.NotConnected;

        var sent: usize = 0;
        while (sent < req.len) {
            const n = posix.send(sock, req[sent..], 0) catch return error.NotConnected;
            if (n == 0) return error.NotConnected;
            sent += n;
        }

        var resp: [1024]u8 = undefined;
        var total: usize = 0;
        while (total < resp.len) {
            const n = posix.recv(sock, resp[total..], 0) catch return error.NotConnected;
            if (n == 0) return error.NotConnected;
            total += n;
            if (mem.indexOf(u8, resp[0..total], "\r\n\r\n") != null) break;
        }

        if (total < 12) return error.NotConnected;
        // HTTP/1.x 200
        if (!mem.startsWith(u8, resp[0..total], "HTTP/1.")) return error.NotConnected;
        if (resp[9] != '2' or resp[10] != '0' or resp[11] != '0') return error.NotConnected;
    }

    pub const IoError = posix.SendError || posix.RecvFromError || error{NotConnected};

    pub fn sendAll(self: *ConnPool, slot: *Slot, data: []const u8) IoError!void {
        _ = self;
        if (slot.tls_stream) |tls_s| {
            tls_s.writeAll(data) catch return error.NotConnected;
            return;
        }
        const fd = slot.stream orelse return error.NotConnected;
        var sent: usize = 0;
        while (sent < data.len) {
            const n = posix.send(fd, data[sent..], 0) catch |err| switch (err) {
                error.WouldBlock => continue,
                else => return err,
            };
            if (n == 0) return error.ConnectionResetByPeer;
            sent += n;
        }
    }

    pub fn recvResponse(self: *ConnPool, slot: *Slot, buf: []u8) IoError!usize {
        _ = self;
        if (slot.tls_stream) |tls_s| {
            var total: usize = 0;
            while (total < buf.len) {
                if (tls_s.eof()) break;
                const n = tls_s.read(buf[total..]) catch {
                    if (total > 0 and responseComplete(buf[0..total]))
                        return total;
                    return error.NotConnected;
                };
                if (n == 0) break;
                total += n;
                if (responseComplete(buf[0..total])) return total;
            }
            return total;
        }
        const fd = slot.stream orelse return error.NotConnected;
        var total: usize = 0;

        while (total < buf.len) {
            const n = posix.recv(fd, buf[total..], 0) catch |err| switch (err) {
                error.WouldBlock => {
                    if (total > 0 and responseComplete(buf[0..total]))
                        return total;
                    continue;
                },
                else => return err,
            };
            if (n == 0) break;
            total += n;

            if (responseComplete(buf[0..total])) return total;
        }

        return total;
    }

    pub fn closeSlot(self: *ConnPool, slot: *Slot) void {
        if (slot.tls_stream) |tls_s| {
            tls_s.close();
            self.allocator.destroy(tls_s);
            slot.tls_stream = null;
            slot.stream = null;
        } else if (slot.stream) |fd| {
            posix.close(fd);
            slot.stream = null;
        }
        slot.state = .free;
        slot.requests_on_conn = 0;
    }

    pub fn activeCount(self: *const ConnPool) u32 {
        return @as(u32, self.config.max_slots) - self.free_count;
    }
};

const ProxyParts = struct {
    host: []const u8,
    port: u16,
};

fn parseProxyUrl(proxy: []const u8) ProxyParts {
    var rest = proxy;
    if (mem.startsWith(u8, rest, "http://")) {
        rest = rest[7..];
    } else if (mem.startsWith(u8, rest, "https://")) {
        rest = rest[8..];
    }
    // Strip trailing slash
    if (rest.len > 0 and rest[rest.len - 1] == '/') {
        rest = rest[0 .. rest.len - 1];
    }
    if (mem.indexOfScalar(u8, rest, ':')) |colon| {
        const port = std.fmt.parseInt(u16, rest[colon + 1 ..], 10) catch 8080;
        return .{ .host = rest[0..colon], .port = port };
    }
    return .{ .host = rest, .port = 8080 };
}

fn resolveAddress(allocator: Allocator, host: []const u8, port: u16) !net.Address {
    return net.Address.resolveIp(host, port) catch {
        const list = net.getAddressList(allocator, host, port) catch
            return error.AddressResolutionFailed;
        defer list.deinit();
        if (list.addrs.len == 0) return error.AddressResolutionFailed;
        return list.addrs[0];
    };
}

fn setSocketTimeout(sock: posix.socket_t, ms: u32) void {
    const tv = posix.timeval{
        .sec = @intCast(ms / 1000),
        .usec = @intCast(@as(u32, ms % 1000) * 1000),
    };
    posix.setsockopt(sock, posix.SOL.SOCKET, posix.SO.RCVTIMEO, mem.asBytes(&tv)) catch {};
    posix.setsockopt(sock, posix.SOL.SOCKET, posix.SO.SNDTIMEO, mem.asBytes(&tv)) catch {};
}

fn setTcpNodelay(sock: posix.socket_t) void {
    const one: i32 = 1;
    const TCP_NODELAY: u32 = 1;
    posix.setsockopt(sock, posix.IPPROTO.TCP, TCP_NODELAY, mem.asBytes(&one)) catch {};
}

fn responseComplete(data: []const u8) bool {
    const hdr_end = mem.indexOf(u8, data, "\r\n\r\n") orelse return false;
    const body_start = hdr_end + 4;
    const header_region = data[0 .. hdr_end + 2];

    const cl_marker = "Content-Length: ";
    if (asciiIndexOf(header_region, cl_marker)) |cl_off| {
        const val_start = cl_off + cl_marker.len;
        const val_end = mem.indexOf(u8, data[val_start .. hdr_end + 2], "\r\n") orelse return false;
        const cl_str = data[val_start .. val_start + val_end];
        const cl = std.fmt.parseUnsigned(u64, cl_str, 10) catch return true;
        return data.len >= body_start + cl;
    }

    if (asciiIndexOf(header_region, "Transfer-Encoding: chunked")) |_| {
        return mem.endsWith(u8, data, "0\r\n\r\n") or mem.endsWith(u8, data, "\r\n0\r\n\r\n");
    }

    return true;
}

fn asciiIndexOf(haystack: []const u8, needle: []const u8) ?usize {
    if (needle.len > haystack.len) return null;
    const limit = haystack.len - needle.len + 1;
    var i: usize = 0;
    while (i < limit) : (i += 1) {
        var match = true;
        for (0..needle.len) |j| {
            const a = haystack[i + j];
            const b = needle[j];
            const la = if (a >= 'A' and a <= 'Z') a + 32 else a;
            const lb = if (b >= 'A' and b <= 'Z') b + 32 else b;
            if (la != lb) {
                match = false;
                break;
            }
        }
        if (match) return i;
    }
    return null;
}

// --- tests ---

test "pool init and deinit" {
    const allocator = std.testing.allocator;
    var pool = try ConnPool.init(allocator, .{
        .target_host = "127.0.0.1",
        .target_port = 80,
        .max_slots = 8,
    });
    defer pool.deinit();

    try std.testing.expectEqual(@as(u32, 8), pool.free_count);
    try std.testing.expectEqual(@as(u32, 0), pool.activeCount());
}

test "acquire and release cycle" {
    const allocator = std.testing.allocator;
    var pool = try ConnPool.init(allocator, .{
        .target_host = "127.0.0.1",
        .target_port = 80,
        .max_slots = 2,
    });
    defer pool.deinit();

    const s1 = pool.acquire().?;
    try std.testing.expectEqual(@as(u32, 1), pool.activeCount());

    const s2 = pool.acquire().?;
    try std.testing.expectEqual(@as(u32, 2), pool.activeCount());

    try std.testing.expect(pool.acquire() == null);

    pool.release(s1);
    try std.testing.expectEqual(@as(u32, 1), pool.activeCount());

    pool.release(s2);
    try std.testing.expectEqual(@as(u32, 0), pool.activeCount());
}

test "pool init with TLS config" {
    const allocator = std.testing.allocator;
    var pool = try ConnPool.init(allocator, .{
        .target_host = "127.0.0.1",
        .target_port = 443,
        .use_tls = true,
        .insecure = true,
        .max_slots = 4,
    });
    defer pool.deinit();

    try std.testing.expect(pool.config.use_tls);
    try std.testing.expect(pool.config.insecure);
    try std.testing.expect(pool.ca_bundle == null);
    try std.testing.expectEqual(@as(u32, 4), pool.free_count);
}

test "slot tls_stream defaults to null" {
    const allocator = std.testing.allocator;
    var pool = try ConnPool.init(allocator, .{
        .target_host = "127.0.0.1",
        .target_port = 80,
        .max_slots = 2,
    });
    defer pool.deinit();

    const slot = pool.acquire().?;
    try std.testing.expect(slot.tls_stream == null);
    pool.release(slot);
}

test "responseComplete with content-length" {
    try std.testing.expect(responseComplete("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"));
    try std.testing.expect(!responseComplete("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhel"));
    try std.testing.expect(responseComplete("HTTP/1.1 204 No Content\r\n\r\n"));
}

test "responseComplete without content-length" {
    try std.testing.expect(responseComplete("HTTP/1.1 304 Not Modified\r\n\r\n"));
}

test "asciiIndexOf case insensitive" {
    try std.testing.expect(asciiIndexOf("Content-Length: 42", "content-length") != null);
    try std.testing.expect(asciiIndexOf("CONTENT-LENGTH: 42", "content-length") != null);
    try std.testing.expect(asciiIndexOf("X-Custom: foo", "content-length") == null);
}

test "parseProxyUrl with http scheme" {
    const p = parseProxyUrl("http://127.0.0.1:8080");
    try std.testing.expectEqualStrings("127.0.0.1", p.host);
    try std.testing.expectEqual(@as(u16, 8080), p.port);
}

test "parseProxyUrl bare host:port" {
    const p = parseProxyUrl("proxy.local:3128");
    try std.testing.expectEqualStrings("proxy.local", p.host);
    try std.testing.expectEqual(@as(u16, 3128), p.port);
}

test "parseProxyUrl default port" {
    const p = parseProxyUrl("http://burp.local");
    try std.testing.expectEqualStrings("burp.local", p.host);
    try std.testing.expectEqual(@as(u16, 8080), p.port);
}

test "parseProxyUrl trailing slash" {
    const p = parseProxyUrl("http://127.0.0.1:8081/");
    try std.testing.expectEqualStrings("127.0.0.1", p.host);
    try std.testing.expectEqual(@as(u16, 8081), p.port);
}

test "pool init with proxy" {
    const allocator = std.testing.allocator;
    var pool = try ConnPool.init(allocator, .{
        .target_host = "127.0.0.1",
        .target_port = 443,
        .use_tls = true,
        .proxy = "http://127.0.0.1:8080",
        .max_slots = 2,
    });
    defer pool.deinit();

    try std.testing.expect(pool.proxy_addr != null);
    try std.testing.expectEqual(@as(u32, 2), pool.free_count);
}
