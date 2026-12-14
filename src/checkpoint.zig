const std = @import("std");
const posix = std.posix;
const mem = std.mem;
const Allocator = mem.Allocator;
const stats_mod = @import("stats.zig");
const FuzzStats = stats_mod.FuzzStats;

var signal_stats: ?*FuzzStats = null;

pub const CheckpointData = struct {
    url: []const u8 = "",
    wordlist_path: []const u8 = "",
    mode: []const u8 = "",
    wordlist_offset: u64 = 0,
    requests_sent: u64 = 0,
    matches_found: u64 = 0,
    errors: u64 = 0,
    extensions: []const []const u8 = &.{},
    timestamp: i64 = 0,
};

pub const Checkpoint = struct {
    path: []const u8,
    fuzz_stats: *FuzzStats,
    allocator: Allocator,

    pub fn init(allocator: Allocator, path: []const u8, fuzz_stats: *FuzzStats) Checkpoint {
        return .{
            .path = if (path.len > 0) path else "zb-resume.json",
            .fuzz_stats = fuzz_stats,
            .allocator = allocator,
        };
    }

    pub fn save(self: *Checkpoint, data: CheckpointData) !void {
        var tmp_buf: [4096]u8 = undefined;
        const tmp_path = std.fmt.bufPrint(&tmp_buf, "{s}.tmp", .{self.path}) catch return error.PathTooLong;

        const file = try std.fs.cwd().createFile(tmp_path, .{});
        defer file.close();

        const w = file.writer();
        try w.writeAll("{\n");
        try w.writeAll("  \"url\": \"");
        try writeJsonStr(w, data.url);
        try w.writeAll("\",\n  \"wordlist_path\": \"");
        try writeJsonStr(w, data.wordlist_path);
        try w.writeAll("\",\n  \"mode\": \"");
        try writeJsonStr(w, data.mode);
        try w.print("\",\n  \"wordlist_offset\": {d},\n", .{data.wordlist_offset});
        try w.print("  \"requests_sent\": {d},\n", .{data.requests_sent});
        try w.print("  \"matches_found\": {d},\n", .{data.matches_found});
        try w.print("  \"errors\": {d},\n", .{data.errors});

        try w.writeAll("  \"extensions\": [");
        for (data.extensions, 0..) |ext, i| {
            if (i > 0) try w.writeAll(", ");
            try w.writeByte('"');
            try writeJsonStr(w, ext);
            try w.writeByte('"');
        }
        try w.writeAll("],\n");

        try w.print("  \"timestamp\": {d}\n", .{data.timestamp});
        try w.writeAll("}\n");

        try std.fs.cwd().rename(tmp_path, self.path);
    }

    pub fn load(allocator: Allocator, path: []const u8) !CheckpointData {
        const effective_path = if (path.len > 0) path else "zb-resume.json";
        const file = try std.fs.cwd().openFile(effective_path, .{});
        defer file.close();

        const content = try file.readToEndAlloc(allocator, 1024 * 1024);
        defer allocator.free(content);

        return parseCheckpoint(allocator, content);
    }

    pub fn freeData(allocator: Allocator, data: *CheckpointData) void {
        if (data.url.len > 0) allocator.free(data.url);
        if (data.wordlist_path.len > 0) allocator.free(data.wordlist_path);
        if (data.mode.len > 0) allocator.free(data.mode);
        for (data.extensions) |ext| {
            allocator.free(ext);
        }
        if (data.extensions.len > 0) allocator.free(data.extensions);
        data.* = .{};
    }
};

pub fn installSignalHandler(fuzz_stats: *FuzzStats) void {
    signal_stats = fuzz_stats;

    const act = posix.Sigaction{
        .handler = .{ .handler = handleSigint },
        .mask = posix.empty_sigset,
        .flags = 0,
    };
    posix.sigaction(posix.SIG.INT, &act, null);
}

fn handleSigint(_: c_int) callconv(.C) void {
    if (signal_stats) |s| {
        s.markDone();
    }
}

fn writeJsonStr(w: anytype, s: []const u8) !void {
    for (s) |c| {
        switch (c) {
            '"' => try w.writeAll("\\\""),
            '\\' => try w.writeAll("\\\\"),
            '\n' => try w.writeAll("\\n"),
            '\r' => try w.writeAll("\\r"),
            '\t' => try w.writeAll("\\t"),
            else => {
                if (c < 0x20) {
                    try w.print("\\u{x:0>4}", .{c});
                } else {
                    try w.writeByte(c);
                }
            },
        }
    }
}

const ParseError = error{
    InvalidJson,
    OutOfMemory,
};

fn parseCheckpoint(allocator: Allocator, raw: []const u8) ParseError!CheckpointData {
    var data = CheckpointData{};
    errdefer Checkpoint.freeData(allocator, &data);

    data.url = extractString(allocator, raw, "\"url\"") catch "";
    data.wordlist_path = extractString(allocator, raw, "\"wordlist_path\"") catch "";
    data.mode = extractString(allocator, raw, "\"mode\"") catch "";
    data.wordlist_offset = extractU64(raw, "\"wordlist_offset\"");
    data.requests_sent = extractU64(raw, "\"requests_sent\"");
    data.matches_found = extractU64(raw, "\"matches_found\"");
    data.errors = extractU64(raw, "\"errors\"");
    data.timestamp = @intCast(extractU64(raw, "\"timestamp\""));
    data.extensions = extractStringArray(allocator, raw, "\"extensions\"") catch &.{};

    return data;
}

fn extractString(allocator: Allocator, raw: []const u8, key: []const u8) ![]const u8 {
    const key_pos = mem.indexOf(u8, raw, key) orelse return "";
    const after_key = raw[key_pos + key.len ..];

    const colon = mem.indexOf(u8, after_key, "\"") orelse return "";
    const val_start = colon + 1;
    const rest = after_key[val_start..];

    var end: usize = 0;
    while (end < rest.len) : (end += 1) {
        if (rest[end] == '"' and (end == 0 or rest[end - 1] != '\\')) break;
    }
    if (end >= rest.len) return "";

    const val = rest[0..end];
    const dup = try allocator.alloc(u8, val.len);
    @memcpy(dup, val);
    return dup;
}

fn extractU64(raw: []const u8, key: []const u8) u64 {
    const key_pos = mem.indexOf(u8, raw, key) orelse return 0;
    const after_key = raw[key_pos + key.len ..];

    const colon = mem.indexOf(u8, after_key, ":") orelse return 0;
    const after_colon = after_key[colon + 1 ..];

    var start: usize = 0;
    while (start < after_colon.len and (after_colon[start] == ' ' or after_colon[start] == '\t')) : (start += 1) {}

    var end: usize = start;
    while (end < after_colon.len and after_colon[end] >= '0' and after_colon[end] <= '9') : (end += 1) {}

    if (end == start) return 0;
    return std.fmt.parseUnsigned(u64, after_colon[start..end], 10) catch 0;
}

fn extractStringArray(allocator: Allocator, raw: []const u8, key: []const u8) ![]const []const u8 {
    const key_pos = mem.indexOf(u8, raw, key) orelse return &.{};
    const after_key = raw[key_pos + key.len ..];

    const bracket_open = mem.indexOf(u8, after_key, "[") orelse return &.{};
    const bracket_close = mem.indexOf(u8, after_key, "]") orelse return &.{};
    if (bracket_close <= bracket_open) return &.{};

    const arr_content = after_key[bracket_open + 1 .. bracket_close];

    var count: usize = 0;
    {
        var i: usize = 0;
        while (i < arr_content.len) : (i += 1) {
            if (arr_content[i] == '"') {
                i += 1;
                while (i < arr_content.len and arr_content[i] != '"') : (i += 1) {}
                count += 1;
            }
        }
    }

    if (count == 0) return &.{};

    const result = try allocator.alloc([]const u8, count);
    errdefer {
        for (result[0..count]) |s| allocator.free(s);
        allocator.free(result);
    }

    var idx: usize = 0;
    var i: usize = 0;
    while (i < arr_content.len and idx < count) : (i += 1) {
        if (arr_content[i] == '"') {
            i += 1;
            const start = i;
            while (i < arr_content.len and arr_content[i] != '"') : (i += 1) {}
            const val = arr_content[start..i];
            const dup = try allocator.alloc(u8, val.len);
            @memcpy(dup, val);
            result[idx] = dup;
            idx += 1;
        }
    }

    return result;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "save and load roundtrip" {
    const allocator = std.testing.allocator;
    var fs = FuzzStats.init(100);
    const test_path = "/tmp/zb-test-checkpoint.json";

    var cp = Checkpoint.init(allocator, test_path, &fs);
    try cp.save(.{
        .url = "http://example.com",
        .wordlist_path = "/tmp/words.txt",
        .mode = "dir",
        .wordlist_offset = 42000,
        .requests_sent = 5000,
        .matches_found = 12,
        .errors = 3,
        .extensions = &.{ "php", "html" },
        .timestamp = 1734100000,
    });

    var loaded = try Checkpoint.load(allocator, test_path);
    defer Checkpoint.freeData(allocator, &loaded);

    try std.testing.expectEqualStrings("http://example.com", loaded.url);
    try std.testing.expectEqualStrings("/tmp/words.txt", loaded.wordlist_path);
    try std.testing.expectEqualStrings("dir", loaded.mode);
    try std.testing.expectEqual(@as(u64, 42000), loaded.wordlist_offset);
    try std.testing.expectEqual(@as(u64, 5000), loaded.requests_sent);
    try std.testing.expectEqual(@as(u64, 12), loaded.matches_found);
    try std.testing.expectEqual(@as(u64, 3), loaded.errors);
    try std.testing.expectEqual(@as(usize, 2), loaded.extensions.len);
    try std.testing.expectEqualStrings("php", loaded.extensions[0]);
    try std.testing.expectEqualStrings("html", loaded.extensions[1]);
    try std.testing.expectEqual(@as(i64, 1734100000), loaded.timestamp);

    std.fs.cwd().deleteFile(test_path) catch {};
    std.fs.cwd().deleteFile("/tmp/zb-test-checkpoint.json.tmp") catch {};
}

test "json format is valid" {
    const allocator = std.testing.allocator;
    var fs = FuzzStats.init(10);
    const test_path = "/tmp/zb-test-format.json";

    var cp = Checkpoint.init(allocator, test_path, &fs);
    try cp.save(.{
        .url = "https://target.com/api",
        .wordlist_path = "/data/big.txt",
        .mode = "fuzz",
        .wordlist_offset = 0,
        .requests_sent = 0,
        .matches_found = 0,
        .errors = 0,
        .extensions = &.{},
        .timestamp = 1700000000,
    });

    const file = try std.fs.cwd().openFile(test_path, .{});
    defer file.close();
    const content = try file.readToEndAlloc(allocator, 1024 * 1024);
    defer allocator.free(content);

    try std.testing.expect(mem.startsWith(u8, content, "{"));
    try std.testing.expect(mem.indexOf(u8, content, "\"url\"") != null);
    try std.testing.expect(mem.indexOf(u8, content, "\"wordlist_offset\": 0") != null);
    try std.testing.expect(mem.indexOf(u8, content, "\"extensions\": []") != null);

    std.fs.cwd().deleteFile(test_path) catch {};
    std.fs.cwd().deleteFile("/tmp/zb-test-format.json.tmp") catch {};
}

test "signal handler sets done" {
    var fs = FuzzStats.init(100);
    try std.testing.expect(!fs.isDone());
    installSignalHandler(&fs);
    handleSigint(0);
    try std.testing.expect(fs.isDone());
}

test "load missing file returns error" {
    const allocator = std.testing.allocator;
    const result = Checkpoint.load(allocator, "/tmp/nonexistent-zb-checkpoint.json");
    try std.testing.expectError(error.FileNotFound, result);
}

test "special characters in url" {
    const allocator = std.testing.allocator;
    var fs = FuzzStats.init(10);
    const test_path = "/tmp/zb-test-special.json";

    var cp = Checkpoint.init(allocator, test_path, &fs);
    try cp.save(.{
        .url = "http://example.com/path?q=a\"b\\c",
        .wordlist_path = "/tmp/w.txt",
        .mode = "dir",
        .wordlist_offset = 100,
        .requests_sent = 50,
        .matches_found = 1,
        .errors = 0,
        .extensions = &.{},
        .timestamp = 1700000000,
    });

    var loaded = try Checkpoint.load(allocator, test_path);
    defer Checkpoint.freeData(allocator, &loaded);

    try std.testing.expectEqual(@as(u64, 100), loaded.wordlist_offset);
    try std.testing.expectEqual(@as(u64, 50), loaded.requests_sent);

    std.fs.cwd().deleteFile(test_path) catch {};
    std.fs.cwd().deleteFile("/tmp/zb-test-special.json.tmp") catch {};
}
