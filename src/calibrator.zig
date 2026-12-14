const std = @import("std");
const mem = std.mem;
const Allocator = mem.Allocator;
const http_engine = @import("net/http_engine.zig");
const pool_mod = @import("net/pool.zig");

const HttpTemplate = http_engine.HttpTemplate;
const HttpResponse = http_engine.HttpResponse;
const ConnPool = pool_mod.ConnPool;

const MAX_PROBES = 16;
const ALPHANUMERIC = "abcdefghijklmnopqrstuvwxyz0123456789";

pub const CalibrationResult = struct {
    is_wildcard: bool,
    baseline_status: ?u16,
    baseline_size: ?u64,
    baseline_words: ?u64,
    baseline_lines: ?u64,

    pub fn isSoft404(self: *const CalibrationResult, status: u16, size: u64, words: u64, lines: u64) bool {
        if (!self.is_wildcard) return false;

        if (self.baseline_status) |bs| {
            if (status != bs) return false;
        }

        var matches: u8 = 0;
        var checks: u8 = 0;

        if (self.baseline_size) |bs| {
            checks += 1;
            const diff = if (size > bs) size - bs else bs - size;
            const threshold = @max(bs / 20, 10);
            if (diff <= threshold) matches += 1;
        }

        if (self.baseline_words) |bw| {
            checks += 1;
            const diff = if (words > bw) words - bw else bw - words;
            const threshold = @max(bw / 20, 2);
            if (diff <= threshold) matches += 1;
        }

        if (self.baseline_lines) |bl| {
            checks += 1;
            const diff = if (lines > bl) lines - bl else bl - lines;
            const threshold = @max(bl / 20, 1);
            if (diff <= threshold) matches += 1;
        }

        if (checks == 0) return self.baseline_status != null;
        return matches >= checks;
    }

    pub fn noWildcard() CalibrationResult {
        return .{
            .is_wildcard = false,
            .baseline_status = null,
            .baseline_size = null,
            .baseline_words = null,
            .baseline_lines = null,
        };
    }
};

const ProbeResponse = struct {
    status: u16,
    size: u64,
    words: u64,
    lines: u64,
};

pub fn calibrate(
    pool: *ConnPool,
    tmpl: *const HttpTemplate,
    pool_mutex: *std.Thread.Mutex,
    probe_count: u8,
) CalibrationResult {
    const count: usize = @min(probe_count, MAX_PROBES);
    if (count == 0) return CalibrationResult.noWildcard();

    var probes: [MAX_PROBES]ProbeResponse = undefined;
    var successful: usize = 0;

    var rng = std.Random.DefaultPrng.init(blk: {
        var seed: u64 = undefined;
        std.posix.getrandom(mem.asBytes(&seed)) catch {
            break :blk @as(u64, @intCast(std.time.nanoTimestamp() & 0x7FFF_FFFF_FFFF_FFFF));
        };
        break :blk seed;
    });
    const random = rng.random();

    var request_buf: [65536]u8 = undefined;
    var response_buf: [1048576]u8 = undefined;
    var word_buf: [32]u8 = undefined;

    for (0..count) |_| {
        const word_len = random.intRangeAtMost(usize, 16, 24);
        for (0..word_len) |j| {
            word_buf[j] = ALPHANUMERIC[random.intRangeAtMost(usize, 0, ALPHANUMERIC.len - 1)];
        }
        const probe_word = word_buf[0..word_len];

        const request_data = tmpl.patch(probe_word, &request_buf);

        const slot = blk: {
            pool_mutex.lock();
            defer pool_mutex.unlock();
            break :blk pool.acquire() orelse continue;
        };

        if (slot.state != .connected) {
            pool.connect(slot) catch {
                pool_mutex.lock();
                pool.closeSlot(slot);
                pool.release(slot);
                pool_mutex.unlock();
                continue;
            };
        }

        pool.sendAll(slot, request_data) catch {
            pool_mutex.lock();
            pool.closeSlot(slot);
            pool.release(slot);
            pool_mutex.unlock();
            continue;
        };

        const recv_len = pool.recvResponse(slot, &response_buf) catch {
            pool_mutex.lock();
            pool.closeSlot(slot);
            pool.release(slot);
            pool_mutex.unlock();
            continue;
        };

        {
            pool_mutex.lock();
            defer pool_mutex.unlock();
            if (recv_len > 0) {
                pool.release(slot);
            } else {
                pool.closeSlot(slot);
                pool.release(slot);
                continue;
            }
        }

        const resp = HttpResponse.parse(response_buf[0..recv_len]) catch continue;

        probes[successful] = .{
            .status = resp.status,
            .size = resp.body.len,
            .words = resp.word_count,
            .lines = resp.line_count,
        };
        successful += 1;
    }

    if (successful < 2) return CalibrationResult.noWildcard();

    return buildBaseline(probes[0..successful]);
}

fn buildBaseline(probes: []const ProbeResponse) CalibrationResult {
    const n = probes.len;
    const threshold = (n + 1) / 2;

    const baseline_status = findMajority(u16, probes, n, threshold, statusAccessor);
    const baseline_size = findMajority(u64, probes, n, threshold, sizeAccessor);
    const baseline_words = findMajority(u64, probes, n, threshold, wordsAccessor);
    const baseline_lines = findMajority(u64, probes, n, threshold, linesAccessor);

    const is_wildcard = baseline_status != null;

    return .{
        .is_wildcard = is_wildcard,
        .baseline_status = baseline_status,
        .baseline_size = baseline_size,
        .baseline_words = baseline_words,
        .baseline_lines = baseline_lines,
    };
}

fn statusAccessor(p: *const ProbeResponse) u16 {
    return p.status;
}
fn sizeAccessor(p: *const ProbeResponse) u64 {
    return p.size;
}
fn wordsAccessor(p: *const ProbeResponse) u64 {
    return p.words;
}
fn linesAccessor(p: *const ProbeResponse) u64 {
    return p.lines;
}

fn findMajority(
    comptime T: type,
    probes: []const ProbeResponse,
    _: usize,
    threshold: usize,
    accessor: *const fn (*const ProbeResponse) T,
) ?T {
    for (probes) |*candidate| {
        const val = accessor(candidate);
        var count: usize = 0;
        for (probes) |*other| {
            if (accessor(other) == val) count += 1;
        }
        if (count >= threshold) return val;
    }
    return null;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "isSoft404 matches wildcard baseline" {
    const cal = CalibrationResult{
        .is_wildcard = true,
        .baseline_status = 200,
        .baseline_size = 1420,
        .baseline_words = 150,
        .baseline_lines = 42,
    };

    try std.testing.expect(cal.isSoft404(200, 1420, 150, 42));
    try std.testing.expect(cal.isSoft404(200, 1425, 151, 42));
    try std.testing.expect(!cal.isSoft404(404, 1420, 150, 42));
    try std.testing.expect(!cal.isSoft404(200, 5000, 150, 42));
    try std.testing.expect(!cal.isSoft404(200, 1420, 500, 42));
}

test "isSoft404 returns false when not wildcard" {
    const cal = CalibrationResult.noWildcard();
    try std.testing.expect(!cal.isSoft404(200, 1420, 150, 42));
}

test "isSoft404 status-only baseline" {
    const cal = CalibrationResult{
        .is_wildcard = true,
        .baseline_status = 200,
        .baseline_size = null,
        .baseline_words = null,
        .baseline_lines = null,
    };

    try std.testing.expect(cal.isSoft404(200, 999, 50, 10));
    try std.testing.expect(!cal.isSoft404(301, 999, 50, 10));
}

test "buildBaseline detects uniform responses" {
    const probes = [_]ProbeResponse{
        .{ .status = 200, .size = 1420, .words = 150, .lines = 42 },
        .{ .status = 200, .size = 1420, .words = 150, .lines = 42 },
        .{ .status = 200, .size = 1420, .words = 150, .lines = 42 },
        .{ .status = 200, .size = 1420, .words = 150, .lines = 42 },
        .{ .status = 200, .size = 1420, .words = 150, .lines = 42 },
        .{ .status = 200, .size = 1420, .words = 150, .lines = 42 },
    };
    const result = buildBaseline(&probes);

    try std.testing.expect(result.is_wildcard);
    try std.testing.expectEqual(@as(?u16, 200), result.baseline_status);
    try std.testing.expectEqual(@as(?u64, 1420), result.baseline_size);
    try std.testing.expectEqual(@as(?u64, 150), result.baseline_words);
    try std.testing.expectEqual(@as(?u64, 42), result.baseline_lines);
}

test "buildBaseline detects no wildcard on varied responses" {
    const probes = [_]ProbeResponse{
        .{ .status = 200, .size = 500, .words = 50, .lines = 10 },
        .{ .status = 404, .size = 100, .words = 10, .lines = 3 },
        .{ .status = 301, .size = 0, .words = 0, .lines = 0 },
        .{ .status = 403, .size = 200, .words = 20, .lines = 5 },
        .{ .status = 200, .size = 800, .words = 80, .lines = 20 },
        .{ .status = 500, .size = 300, .words = 30, .lines = 8 },
    };
    const result = buildBaseline(&probes);

    try std.testing.expect(!result.is_wildcard);
    try std.testing.expectEqual(@as(?u16, null), result.baseline_status);
}

test "buildBaseline with majority but not unanimous" {
    const probes = [_]ProbeResponse{
        .{ .status = 200, .size = 1420, .words = 150, .lines = 42 },
        .{ .status = 200, .size = 1420, .words = 150, .lines = 42 },
        .{ .status = 200, .size = 1420, .words = 150, .lines = 42 },
        .{ .status = 200, .size = 1420, .words = 150, .lines = 42 },
        .{ .status = 404, .size = 100, .words = 10, .lines = 3 },
        .{ .status = 200, .size = 1420, .words = 150, .lines = 42 },
    };
    const result = buildBaseline(&probes);

    try std.testing.expect(result.is_wildcard);
    try std.testing.expectEqual(@as(?u16, 200), result.baseline_status);
    try std.testing.expectEqual(@as(?u64, 1420), result.baseline_size);
}

test "noWildcard factory" {
    const cal = CalibrationResult.noWildcard();
    try std.testing.expect(!cal.is_wildcard);
    try std.testing.expectEqual(@as(?u16, null), cal.baseline_status);
    try std.testing.expectEqual(@as(?u64, null), cal.baseline_size);
    try std.testing.expectEqual(@as(?u64, null), cal.baseline_words);
    try std.testing.expectEqual(@as(?u64, null), cal.baseline_lines);
}
