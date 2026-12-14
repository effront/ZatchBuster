const std = @import("std");

pub const FuzzResult = struct {
    url: []const u8 = "",
    status: u16 = 0,
    size: u64 = 0,
    words: u64 = 0,
    lines: u64 = 0,
    content_type: []const u8 = "",
    redirect_url: []const u8 = "",
    duration_ns: u64 = 0,
};

pub const MatcherConfig = struct {
    match_codes: []const u16 = &.{},
    filter_codes: []const u16 = &.{},
    match_sizes: []const u64 = &.{},
    filter_sizes: []const u64 = &.{},
    match_words: []const u64 = &.{},
    filter_words: []const u64 = &.{},
    match_lines: []const u64 = &.{},
    filter_lines: []const u64 = &.{},
};

pub const Matcher = struct {
    config: MatcherConfig,

    pub fn init(config: MatcherConfig) Matcher {
        return .{ .config = config };
    }

    pub fn shouldKeep(self: *const Matcher, result: *const FuzzResult) bool {
        if (matchesAny(u16, self.config.filter_codes, result.status)) return false;
        if (matchesAny(u64, self.config.filter_sizes, result.size)) return false;
        if (matchesAny(u64, self.config.filter_words, result.words)) return false;
        if (matchesAny(u64, self.config.filter_lines, result.lines)) return false;

        if (self.config.match_codes.len > 0 and !matchesAny(u16, self.config.match_codes, result.status)) return false;
        if (self.config.match_sizes.len > 0 and !matchesAny(u64, self.config.match_sizes, result.size)) return false;
        if (self.config.match_words.len > 0 and !matchesAny(u64, self.config.match_words, result.words)) return false;
        if (self.config.match_lines.len > 0 and !matchesAny(u64, self.config.match_lines, result.lines)) return false;

        return true;
    }
};

fn matchesAny(comptime T: type, haystack: []const T, needle: T) bool {
    for (haystack) |v| {
        if (v == needle) return true;
    }
    return false;
}

pub fn countWords(body: []const u8) u64 {
    var count: u64 = 0;
    var in_word = false;
    for (body) |c| {
        const is_space = c == ' ' or c == '\t' or c == '\n' or c == '\r';
        if (!is_space and !in_word) count += 1;
        in_word = !is_space;
    }
    return count;
}

pub fn countLines(body: []const u8) u64 {
    if (body.len == 0) return 0;
    var count: u64 = 1;
    for (body) |c| {
        if (c == '\n') count += 1;
    }
    return count;
}

pub fn parseStatusCode(response_line: []const u8) u16 {
    // "HTTP/1.1 200 OK" -> find first space, parse next 3 digits
    const after_space = if (std.mem.indexOfScalar(u8, response_line, ' ')) |idx|
        response_line[idx + 1 ..]
    else
        return 0;

    if (after_space.len < 3) return 0;

    return std.fmt.parseInt(u16, after_space[0..3], 10) catch 0;
}

pub fn parseHeaderValue(headers: []const u8, name: []const u8) []const u8 {
    var pos: usize = 0;
    while (pos < headers.len) {
        const line_end = std.mem.indexOfScalarPos(u8, headers, pos, '\n') orelse headers.len;
        const line_raw = headers[pos..line_end];
        const line = if (line_raw.len > 0 and line_raw[line_raw.len - 1] == '\r')
            line_raw[0 .. line_raw.len - 1]
        else
            line_raw;

        if (line.len > name.len + 1 and line[name.len] == ':') {
            if (std.ascii.eqlIgnoreCase(line[0..name.len], name)) {
                var val = line[name.len + 1 ..];
                while (val.len > 0 and val[0] == ' ') val = val[1..];
                return val;
            }
        }
        pos = line_end + 1;
    }
    return "";
}

pub fn parseContentType(headers: []const u8) []const u8 {
    const val = parseHeaderValue(headers, "Content-Type");
    if (val.len == 0) return val;
    // Strip parameters: "text/html; charset=utf-8" -> "text/html"
    return if (std.mem.indexOfScalar(u8, val, ';')) |semi| val[0..semi] else val;
}

pub fn parseRedirectUrl(headers: []const u8) []const u8 {
    return parseHeaderValue(headers, "Location");
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "shouldKeep with match codes" {
    const cfg = MatcherConfig{ .match_codes = &.{ 200, 301 } };
    const m = Matcher.init(cfg);

    var r200 = FuzzResult{ .status = 200 };
    var r404 = FuzzResult{ .status = 404 };
    try std.testing.expect(m.shouldKeep(&r200));
    try std.testing.expect(!m.shouldKeep(&r404));
}

test "shouldKeep with filter codes" {
    const cfg = MatcherConfig{ .filter_codes = &.{404} };
    const m = Matcher.init(cfg);

    var r200 = FuzzResult{ .status = 200 };
    var r404 = FuzzResult{ .status = 404 };
    try std.testing.expect(m.shouldKeep(&r200));
    try std.testing.expect(!m.shouldKeep(&r404));
}

test "shouldKeep with match and filter combined" {
    const cfg = MatcherConfig{
        .match_codes = &.{ 200, 301, 403 },
        .filter_sizes = &.{1420},
    };
    const m = Matcher.init(cfg);

    var pass = FuzzResult{ .status = 200, .size = 500 };
    var fail_code = FuzzResult{ .status = 404, .size = 500 };
    var fail_size = FuzzResult{ .status = 200, .size = 1420 };
    try std.testing.expect(m.shouldKeep(&pass));
    try std.testing.expect(!m.shouldKeep(&fail_code));
    try std.testing.expect(!m.shouldKeep(&fail_size));
}

test "shouldKeep empty config accepts all" {
    const m = Matcher.init(.{});
    var r = FuzzResult{ .status = 500, .size = 99999 };
    try std.testing.expect(m.shouldKeep(&r));
}

test "countWords" {
    try std.testing.expectEqual(@as(u64, 0), countWords(""));
    try std.testing.expectEqual(@as(u64, 1), countWords("hello"));
    try std.testing.expectEqual(@as(u64, 3), countWords("hello  world\tfoo"));
    try std.testing.expectEqual(@as(u64, 2), countWords("  ab cd  "));
}

test "countLines" {
    try std.testing.expectEqual(@as(u64, 0), countLines(""));
    try std.testing.expectEqual(@as(u64, 1), countLines("hello"));
    try std.testing.expectEqual(@as(u64, 3), countLines("a\nb\nc"));
    try std.testing.expectEqual(@as(u64, 2), countLines("a\n"));
}

test "parseStatusCode" {
    try std.testing.expectEqual(@as(u16, 200), parseStatusCode("HTTP/1.1 200 OK"));
    try std.testing.expectEqual(@as(u16, 301), parseStatusCode("HTTP/1.1 301 Moved Permanently"));
    try std.testing.expectEqual(@as(u16, 0), parseStatusCode("garbage"));
    try std.testing.expectEqual(@as(u16, 0), parseStatusCode(""));
}

test "parseContentType" {
    const headers = "Content-Type: text/html; charset=utf-8\r\nServer: nginx\r\n";
    try std.testing.expectEqualStrings("text/html", parseContentType(headers));
}

test "parseRedirectUrl" {
    const headers = "HTTP/1.1 301\r\nLocation: /admin/login\r\nServer: nginx\r\n";
    try std.testing.expectEqualStrings("/admin/login", parseRedirectUrl(headers));
}

test "parseHeaderValue missing" {
    try std.testing.expectEqualStrings("", parseHeaderValue("Server: nginx\r\n", "Location"));
}
