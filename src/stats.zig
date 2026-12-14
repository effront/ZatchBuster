const std = @import("std");
const Atomic = std.atomic.Value;

pub const FuzzStats = struct {
    requests_sent: Atomic(u64) = Atomic(u64).init(0),
    responses_recv: Atomic(u64) = Atomic(u64).init(0),
    matches_found: Atomic(u64) = Atomic(u64).init(0),
    filtered: Atomic(u64) = Atomic(u64).init(0),
    errors: Atomic(u64) = Atomic(u64).init(0),
    status_2xx: Atomic(u64) = Atomic(u64).init(0),
    status_3xx: Atomic(u64) = Atomic(u64).init(0),
    status_4xx: Atomic(u64) = Atomic(u64).init(0),
    status_5xx: Atomic(u64) = Atomic(u64).init(0),
    bytes_recv: Atomic(u64) = Atomic(u64).init(0),
    total_requests: u64 = 0,
    start_time_ns: i128 = 0,
    is_done: Atomic(bool) = Atomic(bool).init(false),

    pub fn init(total: u64) FuzzStats {
        return .{
            .total_requests = total,
            .start_time_ns = std.time.nanoTimestamp(),
        };
    }

    pub fn addSent(self: *FuzzStats, n: u64) void {
        _ = self.requests_sent.fetchAdd(n, .monotonic);
    }

    pub fn addRecv(self: *FuzzStats, n: u64) void {
        _ = self.responses_recv.fetchAdd(n, .monotonic);
    }

    pub fn addMatch(self: *FuzzStats) void {
        _ = self.matches_found.fetchAdd(1, .monotonic);
    }

    pub fn addFiltered(self: *FuzzStats) void {
        _ = self.filtered.fetchAdd(1, .monotonic);
    }

    pub fn addError(self: *FuzzStats) void {
        _ = self.errors.fetchAdd(1, .monotonic);
    }

    pub fn addBytes(self: *FuzzStats, n: u64) void {
        _ = self.bytes_recv.fetchAdd(n, .monotonic);
    }

    pub fn recordStatus(self: *FuzzStats, code: u16) void {
        if (code >= 200 and code < 300) {
            _ = self.status_2xx.fetchAdd(1, .monotonic);
        } else if (code >= 300 and code < 400) {
            _ = self.status_3xx.fetchAdd(1, .monotonic);
        } else if (code >= 400 and code < 500) {
            _ = self.status_4xx.fetchAdd(1, .monotonic);
        } else if (code >= 500) {
            _ = self.status_5xx.fetchAdd(1, .monotonic);
        }
    }

    pub fn markDone(self: *FuzzStats) void {
        self.is_done.store(true, .release);
    }

    pub fn isDone(self: *FuzzStats) bool {
        return self.is_done.load(.acquire);
    }

    pub fn snapshot(self: *FuzzStats) FuzzSnapshot {
        const now_ns = std.time.nanoTimestamp();
        const sent = self.requests_sent.load(.monotonic);
        const elapsed_ns = now_ns - self.start_time_ns;
        const elapsed_secs: f64 = @as(f64, @floatFromInt(elapsed_ns)) / 1_000_000_000.0;

        const progress: f64 = if (self.total_requests > 0)
            @min(@as(f64, @floatFromInt(sent)) / @as(f64, @floatFromInt(self.total_requests)), 1.0)
        else
            0;

        return .{
            .sent = sent,
            .recv = self.responses_recv.load(.monotonic),
            .matches = self.matches_found.load(.monotonic),
            .filtered = self.filtered.load(.monotonic),
            .errors = self.errors.load(.monotonic),
            .s2xx = self.status_2xx.load(.monotonic),
            .s3xx = self.status_3xx.load(.monotonic),
            .s4xx = self.status_4xx.load(.monotonic),
            .s5xx = self.status_5xx.load(.monotonic),
            .bytes = self.bytes_recv.load(.monotonic),
            .total = self.total_requests,
            .progress = progress,
            .elapsed_secs = elapsed_secs,
            .timestamp_ns = now_ns,
        };
    }
};

pub const FuzzSnapshot = struct {
    sent: u64,
    recv: u64,
    matches: u64,
    filtered: u64,
    errors: u64,
    s2xx: u64,
    s3xx: u64,
    s4xx: u64,
    s5xx: u64,
    bytes: u64,
    total: u64,
    progress: f64,
    elapsed_secs: f64,
    timestamp_ns: i128,

    pub fn deltaRps(self: FuzzSnapshot, prev: FuzzSnapshot) f64 {
        const dt_ns = self.timestamp_ns - prev.timestamp_ns;
        if (dt_ns <= 0) return 0;
        const dt_secs: f64 = @as(f64, @floatFromInt(dt_ns)) / 1_000_000_000.0;
        if (dt_secs < 0.001) return 0;
        const d_sent: f64 = @floatFromInt(self.sent -| prev.sent);
        return d_sent / dt_secs;
    }

    pub fn eta(self: FuzzSnapshot, rps: f64) f64 {
        if (rps <= 0 or self.progress >= 1.0) return 0;
        const remaining: f64 = @floatFromInt(self.total -| self.sent);
        return remaining / rps;
    }
};

pub var global: FuzzStats = .{};

test "FuzzStats atomic increments" {
    var s = FuzzStats.init(100);
    s.addSent(10);
    s.addSent(5);
    s.addRecv(3);
    s.addMatch();
    s.addMatch();
    s.addFiltered();
    s.addError();
    s.addBytes(4096);

    const snap = s.snapshot();
    try std.testing.expectEqual(@as(u64, 15), snap.sent);
    try std.testing.expectEqual(@as(u64, 3), snap.recv);
    try std.testing.expectEqual(@as(u64, 2), snap.matches);
    try std.testing.expectEqual(@as(u64, 1), snap.filtered);
    try std.testing.expectEqual(@as(u64, 1), snap.errors);
    try std.testing.expectEqual(@as(u64, 4096), snap.bytes);
    try std.testing.expectEqual(@as(u64, 100), snap.total);
}

test "recordStatus dispatches correctly" {
    var s = FuzzStats.init(10);
    s.recordStatus(200);
    s.recordStatus(204);
    s.recordStatus(301);
    s.recordStatus(404);
    s.recordStatus(403);
    s.recordStatus(500);

    const snap = s.snapshot();
    try std.testing.expectEqual(@as(u64, 2), snap.s2xx);
    try std.testing.expectEqual(@as(u64, 1), snap.s3xx);
    try std.testing.expectEqual(@as(u64, 2), snap.s4xx);
    try std.testing.expectEqual(@as(u64, 1), snap.s5xx);
}

test "done flag ordering" {
    var s = FuzzStats.init(1);
    try std.testing.expect(!s.isDone());
    s.markDone();
    try std.testing.expect(s.isDone());
}

test "deltaRps calculation" {
    const prev = FuzzSnapshot{
        .sent = 1000,
        .recv = 900,
        .matches = 10,
        .filtered = 50,
        .errors = 2,
        .s2xx = 10,
        .s3xx = 0,
        .s4xx = 0,
        .s5xx = 0,
        .bytes = 100000,
        .total = 10000,
        .progress = 0.1,
        .elapsed_secs = 1.0,
        .timestamp_ns = 1_000_000_000,
    };
    const curr = FuzzSnapshot{
        .sent = 2000,
        .recv = 1800,
        .matches = 20,
        .filtered = 100,
        .errors = 4,
        .s2xx = 20,
        .s3xx = 0,
        .s4xx = 0,
        .s5xx = 0,
        .bytes = 200000,
        .total = 10000,
        .progress = 0.2,
        .elapsed_secs = 1.25,
        .timestamp_ns = 1_250_000_000,
    };
    const rps = curr.deltaRps(prev);
    try std.testing.expectApproxEqAbs(@as(f64, 4000.0), rps, 1.0);
}

test "eta calculation" {
    const snap = FuzzSnapshot{
        .sent = 5000,
        .recv = 5000,
        .matches = 0,
        .filtered = 0,
        .errors = 0,
        .s2xx = 0,
        .s3xx = 0,
        .s4xx = 0,
        .s5xx = 0,
        .bytes = 0,
        .total = 10000,
        .progress = 0.5,
        .elapsed_secs = 5.0,
        .timestamp_ns = 5_000_000_000,
    };
    const remaining = snap.eta(1000.0);
    try std.testing.expectApproxEqAbs(@as(f64, 5.0), remaining, 0.01);
}
