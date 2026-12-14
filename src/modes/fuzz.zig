const std = @import("std");
const mem = std.mem;

const FUZZ_KW = "FUZZ";

pub const FuzzLocation = enum {
    url_path,
    url_query,
    header_value,
    host_header,
    post_body,

    pub fn fromStr(s: []const u8) ?FuzzLocation {
        if (mem.eql(u8, s, "url_path")) return .url_path;
        if (mem.eql(u8, s, "url_query")) return .url_query;
        if (mem.eql(u8, s, "header_value")) return .header_value;
        if (mem.eql(u8, s, "host_header")) return .host_header;
        if (mem.eql(u8, s, "post_body")) return .post_body;
        return null;
    }
};

pub const FuzzPlacement = struct {
    locations: [8]FuzzLocation = undefined,
    count: u8 = 0,

    fn add(self: *FuzzPlacement, loc: FuzzLocation) void {
        if (self.count < 8) {
            self.locations[self.count] = loc;
            self.count += 1;
        }
    }

    pub fn has(self: *const FuzzPlacement, loc: FuzzLocation) bool {
        for (self.locations[0..self.count]) |l| {
            if (l == loc) return true;
        }
        return false;
    }
};

pub fn detectFuzzPlacements(
    url: []const u8,
    headers: []const []const u8,
    post_data: []const u8,
) FuzzPlacement {
    var p = FuzzPlacement{};

    if (mem.indexOf(u8, url, FUZZ_KW)) |pos| {
        const query_pos = mem.indexOfScalar(u8, url, '?');
        if (query_pos) |qp| {
            if (pos > qp) {
                p.add(.url_query);
            } else {
                p.add(.url_path);
            }
        } else {
            p.add(.url_path);
        }
    }

    for (headers) |hdr| {
        const sep = mem.indexOf(u8, hdr, ": ") orelse continue;
        const value = hdr[sep + 2 ..];
        if (mem.indexOf(u8, value, FUZZ_KW) == null) continue;

        const name = hdr[0..sep];
        if (isHost(name)) {
            p.add(.host_header);
        } else {
            p.add(.header_value);
        }
    }

    if (post_data.len > 0 and mem.indexOf(u8, post_data, FUZZ_KW) != null) {
        p.add(.post_body);
    }

    return p;
}

fn isHost(name: []const u8) bool {
    if (name.len != 4) return false;
    const expected = "host";
    for (0..4) |i| {
        const c = if (name[i] >= 'A' and name[i] <= 'Z') name[i] + 32 else name[i];
        if (c != expected[i]) return false;
    }
    return true;
}

pub fn validateFuzzKeyword(
    url: []const u8,
    headers: []const []const u8,
    post_data: []const u8,
) bool {
    return detectFuzzPlacements(url, headers, post_data).count > 0;
}

pub fn replaceFuzz(input: []const u8, word: []const u8, buf: []u8) ?[]const u8 {
    const pos = mem.indexOf(u8, input, FUZZ_KW) orelse {
        if (input.len > buf.len) return null;
        @memcpy(buf[0..input.len], input);
        return buf[0..input.len];
    };

    const result_len = input.len - FUZZ_KW.len + word.len;
    if (result_len > buf.len) return null;

    @memcpy(buf[0..pos], input[0..pos]);
    @memcpy(buf[pos..][0..word.len], word);
    const after = input[pos + FUZZ_KW.len ..];
    @memcpy(buf[pos + word.len ..][0..after.len], after);

    return buf[0..result_len];
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "detect FUZZ in URL path" {
    const p = detectFuzzPlacements("http://target.com/FUZZ", &.{}, "");
    try std.testing.expectEqual(@as(u8, 1), p.count);
    try std.testing.expect(p.has(.url_path));
}

test "detect FUZZ in URL query" {
    const p = detectFuzzPlacements("http://target.com/page?param=FUZZ", &.{}, "");
    try std.testing.expectEqual(@as(u8, 1), p.count);
    try std.testing.expect(p.has(.url_query));
}

test "detect FUZZ in Host header" {
    const headers = [_][]const u8{"Host: FUZZ.target.com"};
    const p = detectFuzzPlacements("http://10.10.10.1/", &headers, "");
    try std.testing.expectEqual(@as(u8, 1), p.count);
    try std.testing.expect(p.has(.host_header));
}

test "detect FUZZ in custom header" {
    const headers = [_][]const u8{"X-Custom: FUZZ"};
    const p = detectFuzzPlacements("http://target.com/", &headers, "");
    try std.testing.expectEqual(@as(u8, 1), p.count);
    try std.testing.expect(p.has(.header_value));
}

test "detect FUZZ in POST body" {
    const p = detectFuzzPlacements("http://target.com/login", &.{}, "user=FUZZ&pass=test");
    try std.testing.expectEqual(@as(u8, 1), p.count);
    try std.testing.expect(p.has(.post_body));
}

test "detect FUZZ in multiple locations" {
    const headers = [_][]const u8{"Host: FUZZ.target.com"};
    const p = detectFuzzPlacements("http://target.com/FUZZ", &headers, "data=FUZZ");
    try std.testing.expectEqual(@as(u8, 3), p.count);
    try std.testing.expect(p.has(.url_path));
    try std.testing.expect(p.has(.host_header));
    try std.testing.expect(p.has(.post_body));
}

test "validate returns true when FUZZ present" {
    try std.testing.expect(validateFuzzKeyword("http://target.com/FUZZ", &.{}, ""));
}

test "validate returns false when no FUZZ" {
    try std.testing.expect(!validateFuzzKeyword("http://target.com/page", &.{}, ""));
}

test "replaceFuzz basic" {
    var buf: [256]u8 = undefined;
    const result = replaceFuzz("/path/FUZZ/end", "admin", &buf).?;
    try std.testing.expectEqualStrings("/path/admin/end", result);
}

test "replaceFuzz no keyword returns input unchanged" {
    var buf: [256]u8 = undefined;
    const result = replaceFuzz("/static/file.js", "word", &buf).?;
    try std.testing.expectEqualStrings("/static/file.js", result);
}

test "replaceFuzz buffer overflow returns null" {
    var buf: [5]u8 = undefined;
    const result = replaceFuzz("/FUZZ/long", "verylongword", &buf);
    try std.testing.expect(result == null);
}

test "replaceFuzz at start" {
    var buf: [256]u8 = undefined;
    const result = replaceFuzz("FUZZ.target.com", "sub", &buf).?;
    try std.testing.expectEqualStrings("sub.target.com", result);
}

test "replaceFuzz at end" {
    var buf: [256]u8 = undefined;
    const result = replaceFuzz("param=FUZZ", "value", &buf).?;
    try std.testing.expectEqualStrings("param=value", result);
}

test "case sensitive - fuzz lowercase not matched" {
    const p = detectFuzzPlacements("http://target.com/fuzz", &.{}, "");
    try std.testing.expectEqual(@as(u8, 0), p.count);
}

test "isHost case insensitive" {
    try std.testing.expect(isHost("Host"));
    try std.testing.expect(isHost("HOST"));
    try std.testing.expect(isHost("host"));
    try std.testing.expect(!isHost("Content-Type"));
    try std.testing.expect(!isHost("hos"));
}
