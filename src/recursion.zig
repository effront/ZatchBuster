const std = @import("std");
const Allocator = std.mem.Allocator;

pub const RecursionQueue = struct {
    queue: std.ArrayList(QueueEntry),
    seen: std.StringHashMap(void),
    max_depth: u16,
    mutex: std.Thread.Mutex,
    allocator: Allocator,
    head: usize,

    pub const QueueEntry = struct {
        path: []const u8,
        depth: u16,
    };

    pub fn init(allocator: Allocator, max_depth: u16) RecursionQueue {
        return .{
            .queue = std.ArrayList(QueueEntry).init(allocator),
            .seen = std.StringHashMap(void).init(allocator),
            .max_depth = max_depth,
            .mutex = .{},
            .allocator = allocator,
            .head = 0,
        };
    }

    pub fn deinit(self: *RecursionQueue) void {
        var it = self.seen.keyIterator();
        while (it.next()) |key| {
            self.allocator.free(key.*);
        }
        self.seen.deinit();
        self.queue.deinit();
    }

    pub fn enqueue(self: *RecursionQueue, path: []const u8, current_depth: u16) !bool {
        self.mutex.lock();
        defer self.mutex.unlock();
        return self.enqueueInner(path, current_depth);
    }

    fn enqueueInner(self: *RecursionQueue, path: []const u8, current_depth: u16) !bool {
        const next_depth = current_depth + 1;
        if (next_depth > self.max_depth) return false;

        var norm_buf: [4096]u8 = undefined;
        const normalized = normalizePath(path, &norm_buf) orelse return false;

        if (self.seen.contains(normalized)) return false;

        const owned = try self.allocator.dupe(u8, normalized);
        errdefer self.allocator.free(owned);

        try self.seen.put(owned, {});
        try self.queue.append(.{ .path = owned, .depth = next_depth });
        return true;
    }

    pub fn dequeue(self: *RecursionQueue) ?QueueEntry {
        self.mutex.lock();
        defer self.mutex.unlock();

        if (self.head >= self.queue.items.len) return null;
        const entry = self.queue.items[self.head];
        self.head += 1;
        return entry;
    }

    pub fn hasSeen(self: *RecursionQueue, path: []const u8) bool {
        self.mutex.lock();
        defer self.mutex.unlock();

        var norm_buf: [4096]u8 = undefined;
        const normalized = normalizePath(path, &norm_buf) orelse return false;
        return self.seen.contains(normalized);
    }

    pub fn pending(self: *RecursionQueue) usize {
        self.mutex.lock();
        defer self.mutex.unlock();
        return self.queue.items.len - self.head;
    }

    pub fn isDirectoryResponse(status: u16, url: []const u8, redirect_url: []const u8) bool {
        if ((status == 301 or status == 302 or status == 307 or status == 308) and redirect_url.len > 0) {
            if (redirect_url[redirect_url.len - 1] == '/') return true;
        }
        if (status >= 200 and status < 400 and url.len > 0) {
            if (url[url.len - 1] == '/') return true;
        }
        return false;
    }
};

fn normalizePath(path: []const u8, buf: []u8) ?[]const u8 {
    if (path.len == 0) return null;
    if (path.len + 1 > buf.len) return null;

    var len: usize = 0;
    for (path) |c| {
        buf[len] = if (c >= 'A' and c <= 'Z') c + 32 else c;
        len += 1;
    }

    if (buf[len - 1] != '/') {
        buf[len] = '/';
        len += 1;
    }

    return buf[0..len];
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "enqueue and dequeue FIFO order" {
    const allocator = std.testing.allocator;
    var q = RecursionQueue.init(allocator, 3);
    defer q.deinit();

    try std.testing.expect(try q.enqueue("/admin", 0));
    try std.testing.expect(try q.enqueue("/api", 0));
    try std.testing.expect(try q.enqueue("/static", 0));

    const e1 = q.dequeue().?;
    try std.testing.expectEqualStrings("/admin/", e1.path);
    try std.testing.expectEqual(@as(u16, 1), e1.depth);

    const e2 = q.dequeue().?;
    try std.testing.expectEqualStrings("/api/", e2.path);

    const e3 = q.dequeue().?;
    try std.testing.expectEqualStrings("/static/", e3.path);

    try std.testing.expect(q.dequeue() == null);
}

test "duplicate rejection" {
    const allocator = std.testing.allocator;
    var q = RecursionQueue.init(allocator, 5);
    defer q.deinit();

    try std.testing.expect(try q.enqueue("/admin", 0));
    try std.testing.expect(!try q.enqueue("/admin", 0));
    try std.testing.expect(!try q.enqueue("/admin/", 0));
    try std.testing.expect(!try q.enqueue("/Admin", 0));

    try std.testing.expectEqual(@as(usize, 1), q.pending());
}

test "depth limit enforcement" {
    const allocator = std.testing.allocator;
    var q = RecursionQueue.init(allocator, 2);
    defer q.deinit();

    try std.testing.expect(try q.enqueue("/a", 0));
    try std.testing.expect(try q.enqueue("/a/b", 1));
    try std.testing.expect(!try q.enqueue("/a/b/c", 2));

    const e1 = q.dequeue().?;
    try std.testing.expectEqual(@as(u16, 1), e1.depth);

    const e2 = q.dequeue().?;
    try std.testing.expectEqual(@as(u16, 2), e2.depth);

    try std.testing.expect(q.dequeue() == null);
}

test "hasSeen" {
    const allocator = std.testing.allocator;
    var q = RecursionQueue.init(allocator, 3);
    defer q.deinit();

    try std.testing.expect(!q.hasSeen("/admin"));
    _ = try q.enqueue("/admin", 0);
    try std.testing.expect(q.hasSeen("/admin"));
    try std.testing.expect(q.hasSeen("/admin/"));
    try std.testing.expect(q.hasSeen("/ADMIN"));
}

test "isDirectoryResponse" {
    try std.testing.expect(RecursionQueue.isDirectoryResponse(301, "/admin", "/admin/"));
    try std.testing.expect(RecursionQueue.isDirectoryResponse(302, "/api", "/api/"));
    try std.testing.expect(RecursionQueue.isDirectoryResponse(307, "/x", "/x/"));
    try std.testing.expect(RecursionQueue.isDirectoryResponse(308, "/y", "/y/"));
    try std.testing.expect(!RecursionQueue.isDirectoryResponse(301, "/admin", "/login"));
    try std.testing.expect(!RecursionQueue.isDirectoryResponse(404, "/admin", "/admin/"));

    try std.testing.expect(RecursionQueue.isDirectoryResponse(200, "/dir/", ""));
    try std.testing.expect(!RecursionQueue.isDirectoryResponse(200, "/file", ""));
}

test "pending count" {
    const allocator = std.testing.allocator;
    var q = RecursionQueue.init(allocator, 3);
    defer q.deinit();

    try std.testing.expectEqual(@as(usize, 0), q.pending());
    _ = try q.enqueue("/a", 0);
    _ = try q.enqueue("/b", 0);
    try std.testing.expectEqual(@as(usize, 2), q.pending());
    _ = q.dequeue();
    try std.testing.expectEqual(@as(usize, 1), q.pending());
    _ = q.dequeue();
    try std.testing.expectEqual(@as(usize, 0), q.pending());
}

test "normalizePath adds trailing slash and lowercases" {
    var buf: [4096]u8 = undefined;
    const r1 = normalizePath("/Admin", &buf).?;
    try std.testing.expectEqualStrings("/admin/", r1);

    const r2 = normalizePath("/already/", &buf).?;
    try std.testing.expectEqualStrings("/already/", r2);

    try std.testing.expect(normalizePath("", &buf) == null);
}

test "empty path rejected" {
    const allocator = std.testing.allocator;
    var q = RecursionQueue.init(allocator, 3);
    defer q.deinit();

    try std.testing.expect(!try q.enqueue("", 0));
}
