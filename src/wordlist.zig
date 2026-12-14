const std = @import("std");
const blackrock = @import("blackrock.zig");
const posix = std.posix;
const Allocator = std.mem.Allocator;

pub const WordEntry = struct {
    word: []const u8,
    extension: ?[]const u8,
    index: u64,
};

pub const ShardConfig = struct {
    id: u64,
    total: u64,
};

pub const Wordlist = struct {
    data: []const u8,
    mmap_ptr: []align(std.heap.page_size_min) const u8,
    offsets: []u64,
    word_count: u64,
    extensions: []const []const u8,
    ext_stride: u64,
    cursor: std.atomic.Value(u64),
    shuffle: ?blackrock.BlackRock,
    shard: ?ShardConfig,
    allocator: Allocator,

    pub fn init(
        allocator: Allocator,
        path: []const u8,
        extensions: []const []const u8,
    ) !Wordlist {
        const file = try std.fs.cwd().openFile(path, .{});
        defer file.close();

        const stat = try file.stat();
        const file_size = stat.size;

        if (file_size == 0) {
            return .{
                .data = &.{},
                .mmap_ptr = &.{},
                .offsets = &.{},
                .word_count = 0,
                .extensions = extensions,
                .ext_stride = 1 + extensions.len,
                .cursor = std.atomic.Value(u64).init(0),
                .shuffle = null,
                .shard = null,
                .allocator = allocator,
            };
        }

        const mapped = try posix.mmap(
            null,
            file_size,
            posix.PROT.READ,
            .{ .TYPE = .PRIVATE },
            file.handle,
            0,
        );
        const data: []const u8 = mapped;
        const mmap_ptr = mapped;

        // Count lines first to allocate exact-size offset array.
        // We need line_count + 1 entries: offset[i] = start of line i, offset[line_count] = sentinel past last line.
        var line_count: u64 = 0;
        for (data) |byte| {
            if (byte == '\n') line_count += 1;
        }
        // Handle file without trailing newline
        if (data.len > 0 and data[data.len - 1] != '\n') {
            line_count += 1;
        }

        var raw_offsets = try allocator.alloc(u64, line_count + 1);
        errdefer allocator.free(raw_offsets);

        // Second pass: record start-of-line offsets, skipping blank lines
        var valid_count: u64 = 0;
        var pos: u64 = 0;
        var line_start: u64 = 0;

        while (pos < data.len) : (pos += 1) {
            if (data[@intCast(pos)] == '\n') {
                const line_end = if (pos > 0 and data[@intCast(pos - 1)] == '\r') pos - 1 else pos;
                if (line_end > line_start) {
                    raw_offsets[@intCast(valid_count)] = line_start;
                    valid_count += 1;
                }
                line_start = pos + 1;
            }
        }
        // Last line without trailing newline
        if (line_start < data.len) {
            const line_end = if (data[data.len - 1] == '\r') data.len - 1 else data.len;
            if (line_end > line_start) {
                raw_offsets[@intCast(valid_count)] = line_start;
                valid_count += 1;
            }
        }
        // Sentinel: marks "past end" for the last line's length calculation
        raw_offsets[@intCast(valid_count)] = data.len;

        // Shrink to actual valid line count + 1 sentinel
        if (valid_count + 1 < line_count + 1) {
            const trimmed = try allocator.alloc(u64, valid_count + 1);
            @memcpy(trimmed, raw_offsets[0 .. valid_count + 1]);
            allocator.free(raw_offsets);
            raw_offsets = trimmed;
        }

        return .{
            .data = data,
            .mmap_ptr = mmap_ptr,
            .offsets = raw_offsets[0 .. valid_count + 1],
            .word_count = valid_count,
            .extensions = extensions,
            .ext_stride = 1 + extensions.len,
            .cursor = std.atomic.Value(u64).init(0),
            .shuffle = null,
            .shard = null,
            .allocator = allocator,
        };
    }

    pub fn deinit(self: *Wordlist) void {
        if (self.mmap_ptr.len > 0) {
            posix.munmap(self.mmap_ptr);
        }
        if (self.offsets.len > 0) {
            self.allocator.free(self.offsets);
        }
    }

    pub fn enableShuffle(self: *Wordlist, seed: u64) void {
        self.shuffle = blackrock.BlackRock.init(self.totalRequests(), seed);
    }

    pub fn enableShard(self: *Wordlist, id: u64, total: u64) void {
        self.shard = .{ .id = id, .total = total };
    }

    pub fn totalRequests(self: *const Wordlist) u64 {
        return self.word_count * self.ext_stride;
    }

    pub fn lineCount(self: *const Wordlist) u64 {
        return self.word_count;
    }

    pub fn resumeFrom(self: *Wordlist, index: u64) void {
        self.cursor.store(index, .monotonic);
    }

    pub fn currentOffset(self: *const Wordlist) u64 {
        return self.cursor.load(.monotonic);
    }

    pub fn reset(self: *Wordlist) void {
        self.cursor.store(0, .monotonic);
    }

    pub fn nextWord(self: *Wordlist) ?WordEntry {
        const total = self.totalRequests();
        while (true) {
            const idx = self.cursor.fetchAdd(1, .monotonic);
            if (idx >= total) return null;

            if (self.shard) |s| {
                if (idx % s.total != s.id) continue;
            }

            const resolved = if (self.shuffle) |*br| br.shuffle(idx) else idx;
            return self.entryAt(resolved, idx);
        }
    }

    pub fn wordAt(self: *const Wordlist, index: u64) WordEntry {
        return self.entryAt(index, index);
    }

    fn entryAt(self: *const Wordlist, resolved_index: u64, original_index: u64) WordEntry {
        const word_idx = resolved_index / self.ext_stride;
        const ext_idx = resolved_index % self.ext_stride;

        const clamped = if (word_idx >= self.word_count) self.word_count - 1 else word_idx;

        const start = self.offsets[@intCast(clamped)];
        const end_raw = self.offsets[@intCast(clamped + 1)];
        // Strip trailing \n and \r from the range
        var end = end_raw;
        while (end > start and (self.data[@intCast(end - 1)] == '\n' or self.data[@intCast(end - 1)] == '\r')) {
            end -= 1;
        }

        return .{
            .word = self.data[@intCast(start)..@intCast(end)],
            .extension = if (ext_idx == 0) null else self.extensions[@intCast(ext_idx - 1)],
            .index = original_index,
        };
    }
};

// --- Tests ---

test "empty file" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const file = try tmp.dir.createFile("empty.txt", .{});
    file.close();

    var buf: [256]u8 = undefined;
    const path = try tmp.dir.realpath("empty.txt", &buf);

    var wl = try Wordlist.init(std.testing.allocator, path, &.{});
    defer wl.deinit();

    try std.testing.expectEqual(@as(u64, 0), wl.lineCount());
    try std.testing.expectEqual(@as(u64, 0), wl.totalRequests());
    try std.testing.expect(wl.nextWord() == null);
}

test "basic wordlist" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const file = try tmp.dir.createFile("words.txt", .{});
    try file.writeAll("admin\nlogin\ntest\n");
    file.close();

    var buf: [256]u8 = undefined;
    const path = try tmp.dir.realpath("words.txt", &buf);

    var wl = try Wordlist.init(std.testing.allocator, path, &.{});
    defer wl.deinit();

    try std.testing.expectEqual(@as(u64, 3), wl.lineCount());
    try std.testing.expectEqual(@as(u64, 3), wl.totalRequests());

    const e0 = wl.wordAt(0);
    try std.testing.expectEqualStrings("admin", e0.word);
    try std.testing.expect(e0.extension == null);

    const e1 = wl.wordAt(1);
    try std.testing.expectEqualStrings("login", e1.word);

    const e2 = wl.wordAt(2);
    try std.testing.expectEqualStrings("test", e2.word);
}

test "no trailing newline" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const file = try tmp.dir.createFile("notail.txt", .{});
    try file.writeAll("first\nsecond");
    file.close();

    var buf: [256]u8 = undefined;
    const path = try tmp.dir.realpath("notail.txt", &buf);

    var wl = try Wordlist.init(std.testing.allocator, path, &.{});
    defer wl.deinit();

    try std.testing.expectEqual(@as(u64, 2), wl.lineCount());

    const e0 = wl.wordAt(0);
    try std.testing.expectEqualStrings("first", e0.word);

    const e1 = wl.wordAt(1);
    try std.testing.expectEqualStrings("second", e1.word);
}

test "blank lines skipped" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const file = try tmp.dir.createFile("blanks.txt", .{});
    try file.writeAll("alpha\n\n\nbeta\n\ngamma\n");
    file.close();

    var buf: [256]u8 = undefined;
    const path = try tmp.dir.realpath("blanks.txt", &buf);

    var wl = try Wordlist.init(std.testing.allocator, path, &.{});
    defer wl.deinit();

    try std.testing.expectEqual(@as(u64, 3), wl.lineCount());
    try std.testing.expectEqualStrings("alpha", wl.wordAt(0).word);
    try std.testing.expectEqualStrings("beta", wl.wordAt(1).word);
    try std.testing.expectEqualStrings("gamma", wl.wordAt(2).word);
}

test "extension multiplication" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const file = try tmp.dir.createFile("ext.txt", .{});
    try file.writeAll("admin\nlogin\n");
    file.close();

    var buf: [256]u8 = undefined;
    const path = try tmp.dir.realpath("ext.txt", &buf);

    const exts: []const []const u8 = &.{ "php", "html" };
    var wl = try Wordlist.init(std.testing.allocator, path, exts);
    defer wl.deinit();

    // 2 words * (1 base + 2 ext) = 6
    try std.testing.expectEqual(@as(u64, 6), wl.totalRequests());

    // Index 0: admin (no ext), 1: admin.php, 2: admin.html
    // Index 3: login (no ext), 4: login.php, 5: login.html
    const e0 = wl.wordAt(0);
    try std.testing.expectEqualStrings("admin", e0.word);
    try std.testing.expect(e0.extension == null);

    const e1 = wl.wordAt(1);
    try std.testing.expectEqualStrings("admin", e1.word);
    try std.testing.expectEqualStrings("php", e1.extension.?);

    const e2 = wl.wordAt(2);
    try std.testing.expectEqualStrings("admin", e2.word);
    try std.testing.expectEqualStrings("html", e2.extension.?);

    const e3 = wl.wordAt(3);
    try std.testing.expectEqualStrings("login", e3.word);
    try std.testing.expect(e3.extension == null);
}

test "nextWord sequential" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const file = try tmp.dir.createFile("seq.txt", .{});
    try file.writeAll("a\nb\nc\n");
    file.close();

    var buf: [256]u8 = undefined;
    const path = try tmp.dir.realpath("seq.txt", &buf);

    var wl = try Wordlist.init(std.testing.allocator, path, &.{});
    defer wl.deinit();

    var count: u64 = 0;
    while (wl.nextWord()) |_| {
        count += 1;
    }
    try std.testing.expectEqual(@as(u64, 3), count);
    try std.testing.expect(wl.nextWord() == null);
}

test "shuffle produces all entries" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const file = try tmp.dir.createFile("shuf.txt", .{});
    try file.writeAll("a\nb\nc\nd\ne\n");
    file.close();

    var buf: [256]u8 = undefined;
    const path = try tmp.dir.realpath("shuf.txt", &buf);

    var wl = try Wordlist.init(std.testing.allocator, path, &.{});
    defer wl.deinit();
    wl.enableShuffle(42);

    var seen = [_]bool{false} ** 5;
    var count: u64 = 0;
    while (wl.nextWord()) |entry| {
        const c = entry.word[0];
        seen[c - 'a'] = true;
        count += 1;
    }
    try std.testing.expectEqual(@as(u64, 5), count);
    for (seen) |s| {
        try std.testing.expect(s);
    }
}

test "resume from offset" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const file = try tmp.dir.createFile("resume.txt", .{});
    try file.writeAll("a\nb\nc\nd\ne\n");
    file.close();

    var buf: [256]u8 = undefined;
    const path = try tmp.dir.realpath("resume.txt", &buf);

    var wl = try Wordlist.init(std.testing.allocator, path, &.{});
    defer wl.deinit();
    wl.resumeFrom(3);

    var count: u64 = 0;
    while (wl.nextWord()) |_| {
        count += 1;
    }
    try std.testing.expectEqual(@as(u64, 2), count);
}

test "crlf line endings" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const file = try tmp.dir.createFile("crlf.txt", .{});
    try file.writeAll("admin\r\nlogin\r\ntest\r\n");
    file.close();

    var buf: [256]u8 = undefined;
    const path = try tmp.dir.realpath("crlf.txt", &buf);

    var wl = try Wordlist.init(std.testing.allocator, path, &.{});
    defer wl.deinit();

    try std.testing.expectEqual(@as(u64, 3), wl.lineCount());
    try std.testing.expectEqualStrings("admin", wl.wordAt(0).word);
    try std.testing.expectEqualStrings("login", wl.wordAt(1).word);
    try std.testing.expectEqualStrings("test", wl.wordAt(2).word);
}
