const std = @import("std");
const mem = std.mem;
const Allocator = mem.Allocator;

const FUZZ_MARKER = "FUZZ";

pub const HttpTemplate = struct {
    prefix: []const u8,
    suffix: []const u8,
    body_prefix: ?[]const u8,
    body_suffix: ?[]const u8,
    base_content_length: usize,
    has_body_fuzz: bool,
    buf: []u8,

    pub const CompileError = error{
        NoFuzzKeyword,
        OutOfMemory,
    };

    pub fn compile(
        allocator: Allocator,
        method: []const u8,
        url_path: []const u8,
        host: []const u8,
        headers: []const Header,
        body: ?[]const u8,
        user_agent: []const u8,
    ) CompileError!HttpTemplate {
        var total: usize = 0;
        total += method.len + 1 + url_path.len + " HTTP/1.1\r\n".len;
        total += "Host: ".len + host.len + "\r\n".len;
        total += "User-Agent: ".len + user_agent.len + "\r\n".len;
        total += "Accept: */*\r\n".len;
        total += "Accept-Encoding: identity\r\n".len;
        total += "Connection: keep-alive\r\n".len;

        for (headers) |h| {
            total += h.name.len + ": ".len + h.value.len + "\r\n".len;
        }

        const actual_body = body orelse "";
        const has_body = actual_body.len > 0;

        if (has_body) {
            total += "Content-Length: 00000000\r\n".len;
        }
        total += "\r\n".len;
        total += actual_body.len;

        // 256 extra bytes for FUZZ expansion headroom
        const buf = allocator.alloc(u8, total + 256) catch return CompileError.OutOfMemory;

        var pos: usize = 0;
        pos = appendSlice(buf, pos, method);
        pos = appendSlice(buf, pos, " ");
        pos = appendSlice(buf, pos, url_path);
        pos = appendSlice(buf, pos, " HTTP/1.1\r\n");
        pos = appendSlice(buf, pos, "Host: ");
        pos = appendSlice(buf, pos, host);
        pos = appendSlice(buf, pos, "\r\n");
        pos = appendSlice(buf, pos, "User-Agent: ");
        pos = appendSlice(buf, pos, user_agent);
        pos = appendSlice(buf, pos, "\r\n");
        pos = appendSlice(buf, pos, "Accept: */*\r\n");
        pos = appendSlice(buf, pos, "Accept-Encoding: identity\r\n");
        pos = appendSlice(buf, pos, "Connection: keep-alive\r\n");

        for (headers) |h| {
            pos = appendSlice(buf, pos, h.name);
            pos = appendSlice(buf, pos, ": ");
            pos = appendSlice(buf, pos, h.value);
            pos = appendSlice(buf, pos, "\r\n");
        }

        var content_length_value_offset: usize = 0;
        if (has_body) {
            pos = appendSlice(buf, pos, "Content-Length: ");
            content_length_value_offset = pos;
            pos = appendSlice(buf, pos, "00000000\r\n");
        }

        pos = appendSlice(buf, pos, "\r\n");

        const body_start = pos;
        pos = appendSlice(buf, pos, actual_body);

        const raw = buf[0..pos];

        // Locate FUZZ in the URL/path portion (before headers body)
        if (mem.indexOf(u8, raw[0..body_start], FUZZ_MARKER)) |fuzz_off| {
            return .{
                .prefix = raw[0..fuzz_off],
                .suffix = raw[fuzz_off + FUZZ_MARKER.len ..],
                .body_prefix = null,
                .body_suffix = null,
                .base_content_length = 0,
                .has_body_fuzz = false,
                .buf = buf,
            };
        }

        // Locate FUZZ in body
        if (has_body) {
            const body_data = raw[body_start..];
            if (mem.indexOf(u8, body_data, FUZZ_MARKER)) |body_fuzz_off| {
                const full_body_prefix = raw[0 .. body_start + body_fuzz_off];
                const full_body_suffix = raw[body_start + body_fuzz_off + FUZZ_MARKER.len ..];
                const base_cl = actual_body.len - FUZZ_MARKER.len;
                return .{
                    .prefix = full_body_prefix,
                    .suffix = full_body_suffix,
                    .body_prefix = null,
                    .body_suffix = null,
                    .base_content_length = base_cl,
                    .has_body_fuzz = true,
                    .buf = buf,
                };
            }
        }

        // Check headers for FUZZ
        for (headers) |h| {
            if (mem.indexOf(u8, h.value, FUZZ_MARKER) != null or mem.indexOf(u8, h.name, FUZZ_MARKER) != null) {
                if (mem.indexOf(u8, raw, FUZZ_MARKER)) |fuzz_off| {
                    return .{
                        .prefix = raw[0..fuzz_off],
                        .suffix = raw[fuzz_off + FUZZ_MARKER.len ..],
                        .body_prefix = null,
                        .body_suffix = null,
                        .base_content_length = 0,
                        .has_body_fuzz = false,
                        .buf = buf,
                    };
                }
            }
        }

        // Check host for FUZZ (vhost mode)
        if (mem.indexOf(u8, host, FUZZ_MARKER) != null) {
            if (mem.indexOf(u8, raw, FUZZ_MARKER)) |fuzz_off| {
                return .{
                    .prefix = raw[0..fuzz_off],
                    .suffix = raw[fuzz_off + FUZZ_MARKER.len ..],
                    .body_prefix = null,
                    .body_suffix = null,
                    .base_content_length = 0,
                    .has_body_fuzz = false,
                    .buf = buf,
                };
            }
        }

        allocator.free(buf);
        return CompileError.NoFuzzKeyword;
    }

    pub fn patch(self: *const HttpTemplate, word: []const u8, out: []u8) []const u8 {
        var pos: usize = 0;

        @memcpy(out[pos..][0..self.prefix.len], self.prefix);
        pos += self.prefix.len;

        @memcpy(out[pos..][0..word.len], word);
        pos += word.len;

        if (self.has_body_fuzz) {
            const cl = self.base_content_length + word.len;
            const cl_start = patchContentLength(out, self.prefix.len, cl);
            _ = cl_start;
        }

        @memcpy(out[pos..][0..self.suffix.len], self.suffix);
        pos += self.suffix.len;

        return out[0..pos];
    }

    pub fn deinit(self: *HttpTemplate, allocator: Allocator) void {
        allocator.free(self.buf);
    }

    pub fn maxRequestSize(self: *const HttpTemplate, max_word_len: usize) usize {
        return self.prefix.len + max_word_len + self.suffix.len;
    }
};

fn patchContentLength(buf: []u8, search_start: usize, length: usize) usize {
    const cl_header = "Content-Length: ";
    const haystack = buf[0..search_start];
    const cl_off = mem.lastIndexOf(u8, haystack, cl_header) orelse return search_start;
    const val_start = cl_off + cl_header.len;

    var digits: [8]u8 = undefined;
    const digit_count = formatDecimal(&digits, length);

    var i: usize = 0;
    while (i < 8) : (i += 1) {
        if (i < digit_count) {
            buf[val_start + i] = digits[i];
        } else {
            buf[val_start + i] = ' ';
        }
    }

    return val_start;
}

fn formatDecimal(buf: *[8]u8, val: usize) usize {
    if (val == 0) {
        buf[0] = '0';
        return 1;
    }
    var v = val;
    var count: usize = 0;
    var tmp: [8]u8 = undefined;
    while (v > 0 and count < 8) {
        tmp[count] = @intCast(v % 10 + '0');
        v /= 10;
        count += 1;
    }
    for (0..count) |i| {
        buf[i] = tmp[count - 1 - i];
    }
    return count;
}

fn appendSlice(buf: []u8, pos: usize, data: []const u8) usize {
    @memcpy(buf[pos..][0..data.len], data);
    return pos + data.len;
}

pub const Header = struct {
    name: []const u8,
    value: []const u8,
};

pub const HttpResponse = struct {
    status: u16,
    content_length: ?u64,
    keep_alive: bool,
    location: ?[]const u8,
    content_type: ?[]const u8,
    headers_end: usize,
    body: []const u8,
    word_count: u32,
    line_count: u32,

    pub const ParseError = error{
        InvalidResponse,
        IncompleteResponse,
    };

    pub fn parse(raw: []const u8) ParseError!HttpResponse {
        // Status line: "HTTP/1.x NNN ...\r\n"
        if (raw.len < 12) return ParseError.IncompleteResponse;
        if (!mem.startsWith(u8, raw, "HTTP/1.")) return ParseError.InvalidResponse;

        const status_start = 9;
        if (raw.len < status_start + 3) return ParseError.IncompleteResponse;
        const status = parseDigits3(raw[status_start..][0..3]) orelse return ParseError.InvalidResponse;

        const hdr_end = mem.indexOf(u8, raw, "\r\n\r\n") orelse return ParseError.IncompleteResponse;
        const headers_end = hdr_end + 4;
        const header_block = raw[0..hdr_end];
        const body = raw[headers_end..];

        var content_length: ?u64 = null;
        var keep_alive: bool = (raw[7] == '1'); // HTTP/1.1 defaults to keep-alive
        var location: ?[]const u8 = null;
        var content_type: ?[]const u8 = null;

        var line_start: usize = 0;
        // Skip first line (status line)
        if (mem.indexOf(u8, header_block, "\r\n")) |first_eol| {
            line_start = first_eol + 2;
        }

        while (line_start < header_block.len) {
            const line_end = mem.indexOf(u8, header_block[line_start..], "\r\n") orelse header_block.len - line_start;
            const line = header_block[line_start .. line_start + line_end];
            line_start += line_end + 2;

            if (line.len == 0) break;

            const colon = mem.indexOf(u8, line, ": ") orelse continue;
            const name = line[0..colon];
            const value = line[colon + 2 ..];

            if (eqlIgnoreCase(name, "content-length")) {
                content_length = std.fmt.parseUnsigned(u64, value, 10) catch null;
            } else if (eqlIgnoreCase(name, "connection")) {
                if (eqlIgnoreCase(value, "close")) {
                    keep_alive = false;
                } else if (eqlIgnoreCase(value, "keep-alive")) {
                    keep_alive = true;
                }
            } else if (eqlIgnoreCase(name, "location")) {
                location = value;
            } else if (eqlIgnoreCase(name, "content-type")) {
                content_type = value;
            }
        }

        var wc: u32 = 0;
        var lc: u32 = 0;
        if (body.len > 0) {
            lc = 1;
            var in_word = false;
            for (body) |c| {
                if (c == '\n') lc += 1;
                if (c == ' ' or c == '\t' or c == '\n' or c == '\r') {
                    in_word = false;
                } else {
                    if (!in_word) wc += 1;
                    in_word = true;
                }
            }
        }

        return .{
            .status = status,
            .content_length = content_length,
            .keep_alive = keep_alive,
            .location = location,
            .content_type = content_type,
            .headers_end = headers_end,
            .body = body,
            .word_count = wc,
            .line_count = lc,
        };
    }
};

fn parseDigits3(s: *const [3]u8) ?u16 {
    const d0 = s[0] -% '0';
    const d1 = s[1] -% '0';
    const d2 = s[2] -% '0';
    if (d0 > 9 or d1 > 9 or d2 > 9) return null;
    return @as(u16, d0) * 100 + @as(u16, d1) * 10 + d2;
}

fn eqlIgnoreCase(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    for (a, b) |ac, bc| {
        const la = if (ac >= 'A' and ac <= 'Z') ac + 32 else ac;
        const lb = if (bc >= 'A' and bc <= 'Z') bc + 32 else bc;
        if (la != lb) return false;
    }
    return true;
}

// --- tests ---

test "template compile and patch for URL path FUZZ" {
    const allocator = std.testing.allocator;
    var tmpl = try HttpTemplate.compile(
        allocator,
        "GET",
        "/api/v1/FUZZ",
        "example.com",
        &.{},
        null,
        "zb/0.1",
    );
    defer tmpl.deinit(allocator);

    var out: [2048]u8 = undefined;
    const req = tmpl.patch("users", &out);

    try std.testing.expect(mem.indexOf(u8, req, "GET /api/v1/users HTTP/1.1\r\n") != null);
    try std.testing.expect(mem.indexOf(u8, req, "Host: example.com\r\n") != null);
    try std.testing.expect(mem.indexOf(u8, req, "FUZZ") == null);
}

test "template compile and patch for header FUZZ" {
    const allocator = std.testing.allocator;
    const hdrs = [_]Header{.{ .name = "X-Token", .value = "FUZZ" }};
    var tmpl = try HttpTemplate.compile(
        allocator,
        "GET",
        "/",
        "example.com",
        &hdrs,
        null,
        "zb/0.1",
    );
    defer tmpl.deinit(allocator);

    var out: [2048]u8 = undefined;
    const req = tmpl.patch("secret123", &out);

    try std.testing.expect(mem.indexOf(u8, req, "X-Token: secret123\r\n") != null);
    try std.testing.expect(mem.indexOf(u8, req, "FUZZ") == null);
}

test "template rejects no FUZZ keyword" {
    const allocator = std.testing.allocator;
    const result = HttpTemplate.compile(
        allocator,
        "GET",
        "/static/page",
        "example.com",
        &.{},
        null,
        "zb/0.1",
    );
    try std.testing.expectError(HttpTemplate.CompileError.NoFuzzKeyword, result);
}

test "response parser - 200 OK" {
    const raw = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Type: text/html\r\nConnection: keep-alive\r\n\r\nhello";
    const resp = try HttpResponse.parse(raw);
    try std.testing.expectEqual(@as(u16, 200), resp.status);
    try std.testing.expectEqual(@as(?u64, 5), resp.content_length);
    try std.testing.expect(resp.keep_alive);
    try std.testing.expect(mem.eql(u8, resp.body, "hello"));
    try std.testing.expectEqual(@as(u32, 1), resp.word_count);
    try std.testing.expectEqual(@as(u32, 1), resp.line_count);
}

test "response parser - 301 redirect" {
    const raw = "HTTP/1.1 301 Moved\r\nLocation: /new\r\nConnection: close\r\n\r\n";
    const resp = try HttpResponse.parse(raw);
    try std.testing.expectEqual(@as(u16, 301), resp.status);
    try std.testing.expect(!resp.keep_alive);
    try std.testing.expect(resp.location != null);
    try std.testing.expect(mem.eql(u8, resp.location.?, "/new"));
}

test "response parser - body word and line counts" {
    const raw = "HTTP/1.1 200 OK\r\n\r\nhello world\nfoo bar baz\n";
    const resp = try HttpResponse.parse(raw);
    try std.testing.expectEqual(@as(u32, 5), resp.word_count);
    try std.testing.expectEqual(@as(u32, 3), resp.line_count);
}

test "eqlIgnoreCase" {
    try std.testing.expect(eqlIgnoreCase("Content-Length", "content-length"));
    try std.testing.expect(eqlIgnoreCase("LOCATION", "location"));
    try std.testing.expect(!eqlIgnoreCase("foo", "bar"));
    try std.testing.expect(!eqlIgnoreCase("foo", "fooo"));
}

test "formatDecimal" {
    var buf: [8]u8 = undefined;
    const n = formatDecimal(&buf, 12345);
    try std.testing.expectEqual(@as(usize, 5), n);
    try std.testing.expect(mem.eql(u8, buf[0..5], "12345"));
}

test "formatDecimal zero" {
    var buf: [8]u8 = undefined;
    const n = formatDecimal(&buf, 0);
    try std.testing.expectEqual(@as(usize, 1), n);
    try std.testing.expectEqual(@as(u8, '0'), buf[0]);
}
