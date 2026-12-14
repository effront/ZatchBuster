const std = @import("std");
const mem = std.mem;
const http_engine = @import("net/http_engine.zig");
const pool_mod = @import("net/pool.zig");

const HttpResponse = http_engine.HttpResponse;
const Header = http_engine.Header;
const ConnPool = pool_mod.ConnPool;

pub const VHostResult = struct {
    hostname: []const u8,
    status: u16,
    size: u64,
    words: u64,
    lines: u64,
    content_type: []const u8,
    redirect_url: []const u8,
    duration_ns: u64,
};

pub const VHostBaseline = struct {
    status: u16,
    size: u64,
    words: u64,
    lines: u64,

    pub fn isDifferent(self: *const VHostBaseline, status: u16, size: u64, words: u64, lines: u64) bool {
        if (status != self.status) return true;

        const size_diff = if (size > self.size) size - self.size else self.size - size;
        const size_threshold = @max(self.size / 20, 10);
        if (size_diff > size_threshold) return true;

        const word_diff = if (words > self.words) words - self.words else self.words - words;
        const word_threshold = @max(self.words / 20, 2);
        if (word_diff > word_threshold) return true;

        const line_diff = if (lines > self.lines) lines - self.lines else self.lines - lines;
        const line_threshold = @max(self.lines / 20, 1);
        if (line_diff > line_threshold) return true;

        return false;
    }
};

pub fn getBaseline(
    pool: *ConnPool,
    method: []const u8,
    path: []const u8,
    host: []const u8,
    headers: []const Header,
    pool_mutex: *std.Thread.Mutex,
) ?VHostBaseline {
    var request_buf: [65536]u8 = undefined;
    var response_buf: [1048576]u8 = undefined;

    const request_data = buildRawRequest(&request_buf, method, path, host, headers);

    const slot = blk: {
        pool_mutex.lock();
        defer pool_mutex.unlock();
        break :blk pool.acquire() orelse return null;
    };

    if (slot.state != .connected) {
        pool.connect(slot) catch {
            pool_mutex.lock();
            pool.closeSlot(slot);
            pool.release(slot);
            pool_mutex.unlock();
            return null;
        };
    }

    pool.sendAll(slot, request_data) catch {
        pool_mutex.lock();
        pool.closeSlot(slot);
        pool.release(slot);
        pool_mutex.unlock();
        return null;
    };

    const recv_len = pool.recvResponse(slot, &response_buf) catch {
        pool_mutex.lock();
        pool.closeSlot(slot);
        pool.release(slot);
        pool_mutex.unlock();
        return null;
    };

    {
        pool_mutex.lock();
        defer pool_mutex.unlock();
        if (recv_len > 0) {
            pool.release(slot);
        } else {
            pool.closeSlot(slot);
            pool.release(slot);
            return null;
        }
    }

    const resp = HttpResponse.parse(response_buf[0..recv_len]) catch return null;

    return .{
        .status = resp.status,
        .size = resp.body.len,
        .words = resp.word_count,
        .lines = resp.line_count,
    };
}

pub fn buildHostHeader(word: []const u8, template: []const u8, buf: []u8) []const u8 {
    if (mem.indexOf(u8, template, "FUZZ")) |fuzz_pos| {
        const prefix = template[0..fuzz_pos];
        const suffix = template[fuzz_pos + 4 ..];
        const total = prefix.len + word.len + suffix.len;
        if (total > buf.len) return word;

        @memcpy(buf[0..prefix.len], prefix);
        @memcpy(buf[prefix.len..][0..word.len], word);
        @memcpy(buf[prefix.len + word.len ..][0..suffix.len], suffix);
        return buf[0..total];
    }
    if (word.len <= buf.len) {
        @memcpy(buf[0..word.len], word);
        return buf[0..word.len];
    }
    return word;
}

pub fn buildRawRequest(buf: []u8, method: []const u8, path: []const u8, host: []const u8, headers: []const Header) []const u8 {
    var pos: usize = 0;

    pos = append(buf, pos, method);
    pos = append(buf, pos, " ");
    pos = append(buf, pos, path);
    pos = append(buf, pos, " HTTP/1.1\r\n");
    pos = append(buf, pos, "Host: ");
    pos = append(buf, pos, host);
    pos = append(buf, pos, "\r\n");
    pos = append(buf, pos, "User-Agent: ZatchBuster\r\n");
    pos = append(buf, pos, "Accept: */*\r\n");
    pos = append(buf, pos, "Accept-Encoding: identity\r\n");
    pos = append(buf, pos, "Connection: keep-alive\r\n");

    for (headers) |h| {
        pos = append(buf, pos, h.name);
        pos = append(buf, pos, ": ");
        pos = append(buf, pos, h.value);
        pos = append(buf, pos, "\r\n");
    }

    pos = append(buf, pos, "\r\n");
    return buf[0..pos];
}

fn append(buf: []u8, pos: usize, data: []const u8) usize {
    if (pos + data.len > buf.len) return pos;
    @memcpy(buf[pos..][0..data.len], data);
    return pos + data.len;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "isDifferent - same response" {
    const baseline = VHostBaseline{ .status = 200, .size = 1420, .words = 150, .lines = 42 };
    try std.testing.expect(!baseline.isDifferent(200, 1420, 150, 42));
}

test "isDifferent - within tolerance" {
    const baseline = VHostBaseline{ .status = 200, .size = 1420, .words = 150, .lines = 42 };
    try std.testing.expect(!baseline.isDifferent(200, 1425, 151, 42));
    try std.testing.expect(!baseline.isDifferent(200, 1415, 149, 42));
}

test "isDifferent - different status" {
    const baseline = VHostBaseline{ .status = 200, .size = 1420, .words = 150, .lines = 42 };
    try std.testing.expect(baseline.isDifferent(404, 1420, 150, 42));
    try std.testing.expect(baseline.isDifferent(301, 1420, 150, 42));
}

test "isDifferent - size outside tolerance" {
    const baseline = VHostBaseline{ .status = 200, .size = 1420, .words = 150, .lines = 42 };
    try std.testing.expect(baseline.isDifferent(200, 5000, 150, 42));
    try std.testing.expect(baseline.isDifferent(200, 100, 150, 42));
}

test "isDifferent - words outside tolerance" {
    const baseline = VHostBaseline{ .status = 200, .size = 1420, .words = 150, .lines = 42 };
    try std.testing.expect(baseline.isDifferent(200, 1420, 500, 42));
}

test "isDifferent - lines outside tolerance" {
    const baseline = VHostBaseline{ .status = 200, .size = 1420, .words = 150, .lines = 42 };
    try std.testing.expect(baseline.isDifferent(200, 1420, 150, 100));
}

test "isDifferent - small baseline uses minimum thresholds" {
    const baseline = VHostBaseline{ .status = 200, .size = 5, .words = 1, .lines = 1 };
    try std.testing.expect(!baseline.isDifferent(200, 10, 2, 1));
    try std.testing.expect(baseline.isDifferent(200, 20, 1, 1));
    try std.testing.expect(!baseline.isDifferent(200, 5, 3, 2));
}

test "buildHostHeader - FUZZ replacement" {
    var buf: [256]u8 = undefined;
    const result = buildHostHeader("admin", "FUZZ.target.com", &buf);
    try std.testing.expectEqualStrings("admin.target.com", result);
}

test "buildHostHeader - plain FUZZ template" {
    var buf: [256]u8 = undefined;
    const result = buildHostHeader("myhost.local", "FUZZ", &buf);
    try std.testing.expectEqualStrings("myhost.local", result);
}

test "buildHostHeader - no FUZZ in template returns word" {
    var buf: [256]u8 = undefined;
    const result = buildHostHeader("admin", "static.target.com", &buf);
    try std.testing.expectEqualStrings("admin", result);
}

test "buildHostHeader - FUZZ with prefix and suffix" {
    var buf: [256]u8 = undefined;
    const result = buildHostHeader("dev", "api-FUZZ.internal.corp", &buf);
    try std.testing.expectEqualStrings("api-dev.internal.corp", result);
}

test "buildRawRequest formats correctly" {
    var buf: [4096]u8 = undefined;
    const headers = [_]Header{
        .{ .name = "X-Custom", .value = "test" },
    };
    const req = buildRawRequest(&buf, "GET", "/", "example.com", &headers);

    try std.testing.expect(mem.startsWith(u8, req, "GET / HTTP/1.1\r\n"));
    try std.testing.expect(mem.indexOf(u8, req, "Host: example.com\r\n") != null);
    try std.testing.expect(mem.indexOf(u8, req, "X-Custom: test\r\n") != null);
    try std.testing.expect(mem.endsWith(u8, req, "\r\n\r\n"));
}
