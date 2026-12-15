const std = @import("std");
const cli = @import("cli.zig");
const wordlist_mod = @import("wordlist.zig");
const stats_mod = @import("stats.zig");
const progress_mod = @import("progress.zig");
const throttle_mod = @import("throttle.zig");
const http_engine = @import("net/http_engine.zig");
const pool_mod = @import("net/pool.zig");
const matcher_mod = @import("filters/matcher.zig");
const output_mod = @import("output.zig");
const calibrator_mod = @import("calibrator.zig");
const checkpoint_mod = @import("checkpoint.zig");
const recursion_mod = @import("recursion.zig");
const vhost_mod = @import("vhost.zig");
const fuzz_mod = @import("modes/fuzz.zig");
const dns_mod = @import("net/dns.zig");

const Allocator = std.mem.Allocator;
const posix = std.posix;

const UrlParts = struct {
    scheme: []const u8,
    host: []const u8,
    port: u16,
    path: []const u8,
    use_tls: bool,
};

fn parseUrl(url: []const u8) ?UrlParts {
    var rest = url;
    var use_tls = false;
    var default_port: u16 = 80;

    if (std.mem.startsWith(u8, rest, "https://")) {
        rest = rest[8..];
        use_tls = true;
        default_port = 443;
    } else if (std.mem.startsWith(u8, rest, "http://")) {
        rest = rest[7..];
    } else {
        return null;
    }

    const path_start = std.mem.indexOfScalar(u8, rest, '/') orelse rest.len;
    const host_port = rest[0..path_start];
    const path = if (path_start < rest.len) rest[path_start..] else "/";

    if (std.mem.indexOfScalar(u8, host_port, ':')) |colon| {
        const port = std.fmt.parseInt(u16, host_port[colon + 1 ..], 10) catch return null;
        return .{
            .scheme = if (use_tls) "https" else "http",
            .host = host_port[0..colon],
            .port = port,
            .path = path,
            .use_tls = use_tls,
        };
    }

    return .{
        .scheme = if (use_tls) "https" else "http",
        .host = host_port,
        .port = default_port,
        .path = path,
        .use_tls = use_tls,
    };
}

const WorkerContext = struct {
    wordlist: *wordlist_mod.Wordlist,
    tmpl: *const http_engine.HttpTemplate,
    pool: *pool_mod.ConnPool,
    fuzz_stats: *stats_mod.FuzzStats,
    matcher: *const matcher_mod.Matcher,
    output_writer: *output_mod.OutputWriter,
    throttle: *throttle_mod.Throttle,
    base_url: []const u8,
    base_path: []const u8,
    output_mutex: *std.Thread.Mutex,
    pool_mutex: *std.Thread.Mutex,
    throttle_mutex: *std.Thread.Mutex,
    add_slash: bool,
    calibration: *const calibrator_mod.CalibrationResult,
    recursion_queue: ?*recursion_mod.RecursionQueue,
    current_depth: u16,
    follow_redirects: bool,
    discover_backup: bool,
    is_fuzz_mode: bool,
    fuzz_url_template: []const u8,
    host: []const u8,
    auto_bail: bool,
    auto_tune: bool,
    original_rate: u64,
    last_tune_ns: std.atomic.Value(i64),
};

fn isRedirectStatus(status: u16) bool {
    return status == 301 or status == 302 or status == 303 or status == 307 or status == 308;
}

fn workerFn(ctx: *WorkerContext) void {
    var request_buf: [65536]u8 = undefined;
    var response_buf: [1048576]u8 = undefined;
    var word_buf: [2048]u8 = undefined;

    while (!ctx.fuzz_stats.isDone()) {
        if (ctx.auto_bail or ctx.auto_tune) {
            const snap = ctx.fuzz_stats.snapshot();
            if (ctx.auto_bail and snap.sent > 100 and snap.errors * 4 > snap.sent) {
                ctx.fuzz_stats.markDone();
                return;
            }
            if (ctx.auto_tune and ctx.original_rate > 0 and snap.sent > 50) {
                const now_ms: i64 = @intCast(@divTrunc(std.time.nanoTimestamp(), 1_000_000));
                const last = ctx.last_tune_ns.load(.monotonic);
                const cooldown_ms: i64 = @intCast(ctx.throttle.target_rate / 2 + 1);
                if (now_ms - last > cooldown_ms) {
                    if (ctx.last_tune_ns.cmpxchgStrong(last, now_ms, .monotonic, .monotonic) == null) {
                        ctx.throttle_mutex.lock();
                        if (snap.errors * 4 > snap.sent) {
                            ctx.throttle.adjustRate(ctx.original_rate / 2);
                        } else if (snap.errors * 10 < snap.sent and ctx.throttle.target_rate < ctx.original_rate) {
                            ctx.throttle.adjustRate(ctx.original_rate);
                        }
                        ctx.throttle_mutex.unlock();
                    }
                }
            }
        }
        const batch = blk: {
            ctx.throttle_mutex.lock();
            defer ctx.throttle_mutex.unlock();
            break :blk ctx.throttle.nextBatch();
        };
        var i: u64 = 0;
        while (i < batch.count) : (i += 1) {
            const entry = ctx.wordlist.nextWord() orelse {
                return;
            };

            var word_len: usize = entry.word.len;
            @memcpy(word_buf[0..word_len], entry.word);

            if (!ctx.is_fuzz_mode) {
                if (entry.extension) |ext| {
                    word_buf[word_len] = '.';
                    @memcpy(word_buf[word_len + 1 ..][0..ext.len], ext);
                    word_len += 1 + ext.len;
                }
                if (ctx.add_slash) {
                    word_buf[word_len] = '/';
                    word_len += 1;
                }
            }
            const full_word = word_buf[0..word_len];

            const start_ns = std.time.nanoTimestamp();
            const request_data = ctx.tmpl.patch(full_word, &request_buf);
            ctx.fuzz_stats.addSent(1);

            const slot = blk: {
                ctx.pool_mutex.lock();
                defer ctx.pool_mutex.unlock();
                break :blk ctx.pool.acquire() orelse {
                    ctx.fuzz_stats.addError();
                    continue;
                };
            };

            if (slot.state != .connected) {
                ctx.pool.connect(slot) catch {
                    ctx.fuzz_stats.addError();
                    ctx.pool_mutex.lock();
                    ctx.pool.closeSlot(slot);
                    ctx.pool.release(slot);
                    ctx.pool_mutex.unlock();
                    continue;
                };
            }

            ctx.pool.sendAll(slot, request_data) catch {
                ctx.fuzz_stats.addError();
                ctx.pool_mutex.lock();
                ctx.pool.closeSlot(slot);
                ctx.pool.release(slot);
                ctx.pool_mutex.unlock();
                continue;
            };

            const recv_len = ctx.pool.recvResponse(slot, &response_buf) catch {
                ctx.fuzz_stats.addError();
                ctx.pool_mutex.lock();
                ctx.pool.closeSlot(slot);
                ctx.pool.release(slot);
                ctx.pool_mutex.unlock();
                continue;
            };

            if (recv_len == 0) {
                ctx.fuzz_stats.addError();
                ctx.pool_mutex.lock();
                ctx.pool.closeSlot(slot);
                ctx.pool.release(slot);
                ctx.pool_mutex.unlock();
                continue;
            }

            const end_ns = std.time.nanoTimestamp();
            const duration_ns: u64 = @intCast(@max(end_ns - start_ns, 0));
            ctx.fuzz_stats.addRecv(1);
            ctx.fuzz_stats.addBytes(recv_len);

            const raw = response_buf[0..recv_len];
            var resp = http_engine.HttpResponse.parse(raw) catch {
                ctx.fuzz_stats.addError();
                ctx.pool_mutex.lock();
                ctx.pool.release(slot);
                ctx.pool_mutex.unlock();
                continue;
            };

            ctx.fuzz_stats.recordStatus(resp.status);

            // Follow redirects before releasing the slot
            if (ctx.follow_redirects) {
                var redir_count: u8 = 0;
                while (redir_count < 10 and isRedirectStatus(resp.status)) : (redir_count += 1) {
                    const loc = resp.location orelse break;
                    if (loc.len == 0 or loc[0] != '/') break;

                    const redir_req = vhost_mod.buildRawRequest(
                        &request_buf,
                        "GET",
                        loc,
                        ctx.host,
                        &.{},
                    );

                    ctx.pool.sendAll(slot, redir_req) catch break;
                    const redir_recv = ctx.pool.recvResponse(slot, &response_buf) catch break;
                    if (redir_recv == 0) break;

                    resp = http_engine.HttpResponse.parse(response_buf[0..redir_recv]) catch break;
                }
            }

            {
                ctx.pool_mutex.lock();
                defer ctx.pool_mutex.unlock();
                if (!resp.keep_alive) {
                    ctx.pool.closeSlot(slot);
                } else {
                    slot.requests_on_conn += 1;
                }
                ctx.pool.release(slot);
            }

            var url_buf: [4096]u8 = undefined;
            const result_url = if (ctx.is_fuzz_mode) blk: {
                break :blk fuzz_mod.replaceFuzz(ctx.fuzz_url_template, full_word, &url_buf) orelse ctx.fuzz_url_template;
            } else blk: {
                const url_len = buildUrl(&url_buf, ctx.base_url, ctx.base_path, full_word);
                break :blk url_buf[0..url_len];
            };

            const result = matcher_mod.FuzzResult{
                .url = result_url,
                .status = resp.status,
                .size = resp.body.len,
                .words = resp.word_count,
                .lines = resp.line_count,
                .content_type = resp.content_type orelse "",
                .redirect_url = resp.location orelse "",
                .duration_ns = duration_ns,
            };

            if (ctx.calibration.isSoft404(resp.status, resp.body.len, resp.word_count, resp.line_count)) {
                ctx.fuzz_stats.addFiltered();
            } else if (ctx.matcher.shouldKeep(&result)) {
                ctx.fuzz_stats.addMatch();
                ctx.output_mutex.lock();
                ctx.output_writer.writeResult(&result) catch {};
                ctx.output_writer.flush() catch {};
                ctx.output_mutex.unlock();

                if (ctx.recursion_queue) |rq| {
                    if (recursion_mod.RecursionQueue.isDirectoryResponse(resp.status, result_url, resp.location orelse "")) {
                        _ = rq.enqueue(result_url, ctx.current_depth) catch {};
                    }
                }

                if (ctx.discover_backup and !ctx.is_fuzz_mode) {
                    probeBackups(ctx, full_word);
                }
            } else {
                ctx.fuzz_stats.addFiltered();
            }
        }

        if (batch.sleep_ns > 0) {
            std.time.sleep(batch.sleep_ns);
        }
    }
}

fn probeBackups(ctx: *WorkerContext, word: []const u8) void {
    const backup_exts = [_][]const u8{ ".bak", ".old", ".swp", ".tmp", ".orig", ".backup", ".save", ".bkp", "~", ".copy" };
    var req_buf: [65536]u8 = undefined;
    var resp_buf: [1048576]u8 = undefined;

    for (backup_exts) |ext| {
        var bk_buf: [2048]u8 = undefined;
        if (word.len + ext.len > bk_buf.len) continue;

        @memcpy(bk_buf[0..word.len], word);
        @memcpy(bk_buf[word.len..][0..ext.len], ext);
        const backup_word = bk_buf[0 .. word.len + ext.len];

        const request_data = ctx.tmpl.patch(backup_word, &req_buf);
        ctx.fuzz_stats.addSent(1);

        const slot = blk: {
            ctx.pool_mutex.lock();
            defer ctx.pool_mutex.unlock();
            break :blk ctx.pool.acquire() orelse {
                ctx.fuzz_stats.addError();
                continue;
            };
        };

        if (slot.state != .connected) {
            ctx.pool.connect(slot) catch {
                ctx.fuzz_stats.addError();
                ctx.pool_mutex.lock();
                ctx.pool.closeSlot(slot);
                ctx.pool.release(slot);
                ctx.pool_mutex.unlock();
                continue;
            };
        }

        ctx.pool.sendAll(slot, request_data) catch {
            ctx.fuzz_stats.addError();
            ctx.pool_mutex.lock();
            ctx.pool.closeSlot(slot);
            ctx.pool.release(slot);
            ctx.pool_mutex.unlock();
            continue;
        };

        const recv_len = ctx.pool.recvResponse(slot, &resp_buf) catch {
            ctx.fuzz_stats.addError();
            ctx.pool_mutex.lock();
            ctx.pool.closeSlot(slot);
            ctx.pool.release(slot);
            ctx.pool_mutex.unlock();
            continue;
        };

        if (recv_len == 0) {
            ctx.pool_mutex.lock();
            ctx.pool.closeSlot(slot);
            ctx.pool.release(slot);
            ctx.pool_mutex.unlock();
            continue;
        }

        const parsed = http_engine.HttpResponse.parse(resp_buf[0..recv_len]) catch {
            ctx.pool_mutex.lock();
            ctx.pool.release(slot);
            ctx.pool_mutex.unlock();
            continue;
        };

        ctx.fuzz_stats.recordStatus(parsed.status);

        {
            ctx.pool_mutex.lock();
            defer ctx.pool_mutex.unlock();
            if (!parsed.keep_alive) {
                ctx.pool.closeSlot(slot);
            } else {
                slot.requests_on_conn += 1;
            }
            ctx.pool.release(slot);
        }

        if (ctx.calibration.isSoft404(parsed.status, parsed.body.len, parsed.word_count, parsed.line_count)) {
            continue;
        }

        var url_buf: [4096]u8 = undefined;
        const url_len = buildUrl(&url_buf, ctx.base_url, ctx.base_path, backup_word);

        const bk_result = matcher_mod.FuzzResult{
            .url = url_buf[0..url_len],
            .status = parsed.status,
            .size = parsed.body.len,
            .words = parsed.word_count,
            .lines = parsed.line_count,
            .content_type = parsed.content_type orelse "",
            .redirect_url = parsed.location orelse "",
            .duration_ns = 0,
        };

        if (ctx.matcher.shouldKeep(&bk_result)) {
            ctx.fuzz_stats.addMatch();
            ctx.output_mutex.lock();
            ctx.output_writer.writeResult(&bk_result) catch {};
            ctx.output_writer.flush() catch {};
            ctx.output_mutex.unlock();
        }
    }
}

fn buildUrl(buf: []u8, base_url: []const u8, base_path: []const u8, word: []const u8) usize {
    var pos: usize = 0;
    @memcpy(buf[pos..][0..base_url.len], base_url);
    pos += base_url.len;

    if (base_path.len > 1) {
        @memcpy(buf[pos..][0..base_path.len], base_path);
        pos += base_path.len;
    }

    if (pos > 0 and buf[pos - 1] != '/') {
        buf[pos] = '/';
        pos += 1;
    }

    @memcpy(buf[pos..][0..word.len], word);
    pos += word.len;

    return pos;
}

pub fn main() !void {
    var gpa = std.heap.GeneralPurposeAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    const stderr = std.io.getStdErr().writer();

    var config = cli.parse(allocator) catch |err| {
        switch (err) {
            error.OutOfMemory => stderr.writeAll("error: out of memory\n") catch {},
            else => stderr.print("error: {s}\n", .{@errorName(err)}) catch {},
        }
        std.process.exit(1);
    };
    defer config.deinit();

    if (!config.quiet and !config.silent) {
        cli.printBanner(stderr);
    }

    switch (config.mode) {
        .dir => try runDirMode(allocator, &config),
        .vhost => try runVHostMode(allocator, &config),
        .fuzz => try runFuzzMode(allocator, &config),
        .dns => try runDnsMode(allocator, &config),
    }
}

fn runDirMode(allocator: Allocator, config: *cli.Config) !void {
    const stderr = std.io.getStdErr().writer();

    const url_parts = parseUrl(config.url) orelse {
        stderr.writeAll("error: invalid URL format\n") catch {};
        std.process.exit(1);
    };

    const is_fuzz = config.mode == .fuzz;

    var wl = wordlist_mod.Wordlist.init(
        allocator,
        config.wordlist_path,
        if (is_fuzz) &.{} else config.extensions.items,
    ) catch {
        stderr.writeAll("error: failed to load wordlist\n") catch {};
        std.process.exit(1);
    };
    defer wl.deinit();

    if (config.shuffle) {
        wl.enableShuffle(config.seed);
    }
    if (config.shard_total > 1) {
        wl.enableShard(config.shard_id, config.shard_total);
    }

    const total = wl.totalRequests();

    if (!config.quiet and !config.silent) {
        cli.printConfigSummary(config, stderr);
        stderr.print("  Requests: {d}\n\n", .{total}) catch {};
    }

    var fuzz_path_buf: [4096]u8 = undefined;
    const fuzz_path = if (is_fuzz) url_parts.path else blk: {
        const p = url_parts.path;
        var len: usize = 0;
        @memcpy(fuzz_path_buf[0..p.len], p);
        len = p.len;
        if (len > 0 and fuzz_path_buf[len - 1] != '/') {
            fuzz_path_buf[len] = '/';
            len += 1;
        }
        @memcpy(fuzz_path_buf[len..][0..4], "FUZZ");
        len += 4;
        break :blk fuzz_path_buf[0..len];
    };

    var headers_arr: [64]http_engine.Header = undefined;
    var header_count: usize = 0;
    for (config.headers.items) |h| {
        if (std.mem.indexOf(u8, h, ": ")) |colon| {
            if (header_count < 64) {
                headers_arr[header_count] = .{
                    .name = h[0..colon],
                    .value = h[colon + 2 ..],
                };
                header_count += 1;
            }
        }
    }

    if (config.cookies.len > 0 and header_count < 64) {
        headers_arr[header_count] = .{ .name = "Cookie", .value = config.cookies };
        header_count += 1;
    }

    var tmpl = http_engine.HttpTemplate.compile(
        allocator,
        config.method,
        fuzz_path,
        url_parts.host,
        headers_arr[0..header_count],
        if (config.post_data.len > 0) config.post_data else null,
        config.user_agent,
    ) catch {
        stderr.writeAll("error: failed to compile HTTP template\n") catch {};
        std.process.exit(1);
    };
    defer tmpl.deinit(allocator);

    var pool = pool_mod.ConnPool.init(allocator, .{
        .target_host = url_parts.host,
        .target_port = url_parts.port,
        .use_tls = url_parts.use_tls,
        .insecure = config.insecure,
        .timeout_ms = config.timeout_ms,
        .max_slots = @min(@as(u16, config.threads) *| 4, 1024),
        .proxy = config.proxy,
    }) catch {
        stderr.writeAll("error: failed to initialize connection pool\n") catch {};
        std.process.exit(1);
    };
    defer pool.deinit();

    const match_cfg = matcher_mod.MatcherConfig{
        .match_codes = config.effectiveMatchCodes(),
        .filter_codes = config.filter_codes.items,
        .match_sizes = config.match_sizes.items,
        .filter_sizes = config.filter_sizes.items,
        .match_words = config.match_words.items,
        .filter_words = config.filter_words.items,
        .match_lines = config.match_lines.items,
        .filter_lines = config.filter_lines.items,
    };
    const matcher = matcher_mod.Matcher.init(match_cfg);

    var out_writer = output_mod.OutputWriter.init(
        allocator,
        config.output_path,
        switch (config.output_format) {
            .normal => .normal,
            .json => .json,
            .ndjson => .ndjson,
            .csv => .csv,
        },
    ) catch {
        stderr.writeAll("error: failed to open output file\n") catch {};
        std.process.exit(1);
    };
    defer out_writer.deinit();

    try out_writer.writeHeader();

    var fuzz_stats = stats_mod.FuzzStats.init(total);
    var throttle = throttle_mod.Throttle.init(config.rate);
    var output_mutex = std.Thread.Mutex{};
    var pool_mutex = std.Thread.Mutex{};
    var throttle_mutex = std.Thread.Mutex{};

    checkpoint_mod.installSignalHandler(&fuzz_stats);

    var checkpoint = checkpoint_mod.Checkpoint.init(allocator, config.resume_path, &fuzz_stats);

    if (config.resume_path.len > 0) {
        if (checkpoint_mod.Checkpoint.load(allocator, config.resume_path)) |loaded| {
            var data = loaded;
            defer checkpoint_mod.Checkpoint.freeData(allocator, &data);
            if (data.wordlist_offset > 0) {
                wl.resumeFrom(data.wordlist_offset);
                if (!config.quiet and !config.silent) {
                    stderr.print("  Resuming from offset {d} ({d} requests done)\n", .{ data.wordlist_offset, data.requests_sent }) catch {};
                }
            }
        } else |_| {
            if (!config.quiet and !config.silent) {
                stderr.writeAll("  No resume file found, starting fresh\n") catch {};
            }
        }
    }

    const calibration = blk: {
        if (!config.no_calibrate and !is_fuzz) {
            if (!config.quiet and !config.silent) {
                stderr.writeAll("  Calibrating soft-404 detection...\n") catch {};
            }
            break :blk calibrator_mod.calibrate(&pool, &tmpl, &pool_mutex, 6);
        }
        break :blk calibrator_mod.CalibrationResult.noWildcard();
    };

    if (!config.quiet and !config.silent and calibration.is_wildcard) {
        stderr.writeAll("  Wildcard detected! Soft-404 filter active.\n") catch {};
    }

    const use_recursion = config.recursive and !is_fuzz;
    var recursion_queue: ?recursion_mod.RecursionQueue = if (use_recursion)
        recursion_mod.RecursionQueue.init(allocator, config.depth)
    else
        null;
    defer {
        if (recursion_queue) |*rq| rq.deinit();
    }

    var progress_bar = progress_mod.ProgressBar.init(&fuzz_stats, config.quiet or config.silent);
    _ = progress_bar.start() catch {};

    var base_url_buf: [4096]u8 = undefined;
    const base_url_len = blk: {
        var len: usize = 0;
        const scheme = if (url_parts.use_tls) "https://" else "http://";
        @memcpy(base_url_buf[0..scheme.len], scheme);
        len += scheme.len;
        @memcpy(base_url_buf[len..][0..url_parts.host.len], url_parts.host);
        len += url_parts.host.len;
        if ((url_parts.use_tls and url_parts.port != 443) or (!url_parts.use_tls and url_parts.port != 80)) {
            const port_str = std.fmt.bufPrint(base_url_buf[len..], ":{d}", .{url_parts.port}) catch "";
            len += port_str.len;
        }
        break :blk len;
    };
    const base_url = base_url_buf[0..base_url_len];

    var ctx = WorkerContext{
        .wordlist = &wl,
        .tmpl = &tmpl,
        .pool = &pool,
        .fuzz_stats = &fuzz_stats,
        .matcher = &matcher,
        .output_writer = &out_writer,
        .throttle = &throttle,
        .base_url = base_url,
        .base_path = url_parts.path,
        .output_mutex = &output_mutex,
        .pool_mutex = &pool_mutex,
        .throttle_mutex = &throttle_mutex,
        .add_slash = if (is_fuzz) false else config.add_slash,
        .calibration = &calibration,
        .recursion_queue = if (recursion_queue) |*rq| rq else null,
        .current_depth = 0,
        .follow_redirects = config.follow_redirects,
        .discover_backup = if (is_fuzz) false else config.discover_backup,
        .is_fuzz_mode = is_fuzz,
        .fuzz_url_template = config.url,
        .host = url_parts.host,
        .auto_bail = config.auto_bail,
        .auto_tune = config.auto_tune,
        .original_rate = config.rate,
        .last_tune_ns = std.atomic.Value(i64).init(0),
    };

    var threads: [256]std.Thread = undefined;
    const thread_count: usize = @min(config.threads, 256);

    for (0..thread_count) |ti| {
        threads[ti] = std.Thread.spawn(.{}, workerFn, .{&ctx}) catch {
            stderr.print("warning: could not spawn worker thread {d}\n", .{ti}) catch {};
            break;
        };
    }

    for (0..thread_count) |ti| {
        threads[ti].join();
    }

    if (fuzz_stats.isDone() and !use_recursion) {
        // Normal completion or Ctrl+C
    } else if (recursion_queue != null) {
        while (recursion_queue.?.dequeue()) |entry| {
            if (fuzz_stats.isDone()) break;
            if (!config.quiet and !config.silent) {
                stderr.print("\n  Recursing into: {s} (depth {d})\n", .{ entry.path, entry.depth }) catch {};
            }
            wl.reset();
            ctx.base_path = entry.path;
            ctx.current_depth = entry.depth;

            for (0..thread_count) |ti| {
                threads[ti] = std.Thread.spawn(.{}, workerFn, .{&ctx}) catch break;
            }
            for (0..thread_count) |ti| {
                threads[ti].join();
            }
        }
    }

    const interrupted = fuzz_stats.isDone();
    fuzz_stats.markDone();
    progress_bar.stop();

    if (interrupted) {
        checkpoint.save(.{
            .url = config.url,
            .wordlist_path = config.wordlist_path,
            .mode = @tagName(config.mode),
            .wordlist_offset = wl.currentOffset(),
            .requests_sent = fuzz_stats.snapshot().sent,
            .matches_found = fuzz_stats.snapshot().matches,
            .errors = fuzz_stats.snapshot().errors,
            .extensions = config.extensions.items,
            .timestamp = std.time.timestamp(),
        }) catch {};
        if (!config.quiet and !config.silent) {
            stderr.print("\n  Interrupted! Resume with --resume\n", .{}) catch {};
        }
    }

    const snap = fuzz_stats.snapshot();
    try out_writer.writeFooter(.{
        .requests_sent = snap.sent,
        .matches_found = snap.matches,
        .filtered = snap.filtered,
        .errors = snap.errors,
        .duration_ms = @intFromFloat(snap.elapsed_secs * 1000.0),
    });
    try out_writer.flush();
}

fn runVHostMode(allocator: Allocator, config: *cli.Config) !void {
    const stderr = std.io.getStdErr().writer();

    const url_parts = parseUrl(config.url) orelse {
        stderr.writeAll("error: invalid URL format\n") catch {};
        std.process.exit(1);
    };

    var wl = wordlist_mod.Wordlist.init(allocator, config.wordlist_path, &.{}) catch {
        stderr.writeAll("error: failed to load wordlist\n") catch {};
        std.process.exit(1);
    };
    defer wl.deinit();

    if (config.shuffle) wl.enableShuffle(config.seed);

    const total = wl.totalRequests();
    if (!config.quiet and !config.silent) {
        cli.printConfigSummary(config, stderr);
        stderr.print("  Requests: {d}\n\n", .{total}) catch {};
    }

    var host_tmpl_buf: [4096]u8 = undefined;
    const host_template = blk: {
        for (config.headers.items) |h| {
            if (h.len > 6 and (h[0] == 'H' or h[0] == 'h') and
                (h[1] == 'o' or h[1] == 'O') and
                (h[2] == 's' or h[2] == 'S') and
                (h[3] == 't' or h[3] == 'T') and h[4] == ':')
            {
                const val = std.mem.trim(u8, h[5..], " ");
                break :blk val;
            }
        }
        const len = std.fmt.bufPrint(&host_tmpl_buf, "FUZZ.{s}", .{url_parts.host}) catch url_parts.host;
        break :blk len;
    };

    var pool = pool_mod.ConnPool.init(allocator, .{
        .target_host = url_parts.host,
        .target_port = url_parts.port,
        .use_tls = url_parts.use_tls,
        .insecure = config.insecure,
        .timeout_ms = config.timeout_ms,
        .max_slots = @min(@as(u16, config.threads) *| 4, 1024),
        .proxy = config.proxy,
    }) catch {
        stderr.writeAll("error: failed to initialize connection pool\n") catch {};
        std.process.exit(1);
    };
    defer pool.deinit();

    var pool_mutex = std.Thread.Mutex{};

    if (!config.quiet and !config.silent) {
        stderr.writeAll("  Getting VHost baseline...\n") catch {};
    }

    const baseline = vhost_mod.getBaseline(
        &pool,
        config.method,
        url_parts.path,
        url_parts.host,
        &.{},
        &pool_mutex,
    ) orelse blk: {
        stderr.writeAll("warning: could not get baseline, all responses will be shown\n") catch {};
        break :blk vhost_mod.VHostBaseline{ .status = 0, .size = 0, .words = 0, .lines = 0 };
    };

    if (!config.quiet and !config.silent) {
        stderr.print("  Baseline: {d} / {d}B / {d}W / {d}L\n\n", .{
            baseline.status, baseline.size, baseline.words, baseline.lines,
        }) catch {};
    }

    var fuzz_stats = stats_mod.FuzzStats.init(total);
    var throttle = throttle_mod.Throttle.init(config.rate);
    var output_mutex = std.Thread.Mutex{};
    var throttle_mutex = std.Thread.Mutex{};

    checkpoint_mod.installSignalHandler(&fuzz_stats);

    var out_writer = output_mod.OutputWriter.init(
        allocator,
        config.output_path,
        switch (config.output_format) {
            .normal => .normal,
            .json => .json,
            .ndjson => .ndjson,
            .csv => .csv,
        },
    ) catch {
        stderr.writeAll("error: failed to open output file\n") catch {};
        std.process.exit(1);
    };
    defer out_writer.deinit();
    try out_writer.writeHeader();

    var progress_bar = progress_mod.ProgressBar.init(&fuzz_stats, config.quiet or config.silent);
    _ = progress_bar.start() catch {};

    const VHostWorkerCtx = struct {
        wl: *wordlist_mod.Wordlist,
        pool: *pool_mod.ConnPool,
        fuzz_stats: *stats_mod.FuzzStats,
        throttle: *throttle_mod.Throttle,
        output_writer: *output_mod.OutputWriter,
        baseline: *const vhost_mod.VHostBaseline,
        host_template: []const u8,
        method: []const u8,
        path: []const u8,
        host: []const u8,
        output_mutex: *std.Thread.Mutex,
        pool_mutex: *std.Thread.Mutex,
        throttle_mutex: *std.Thread.Mutex,
        auto_bail: bool,
        auto_tune: bool,
        original_rate: u64,
        last_tune_ns: std.atomic.Value(i64),
    };

    var vctx = VHostWorkerCtx{
        .wl = &wl,
        .pool = &pool,
        .fuzz_stats = &fuzz_stats,
        .throttle = &throttle,
        .output_writer = &out_writer,
        .baseline = &baseline,
        .host_template = host_template,
        .method = config.method,
        .path = url_parts.path,
        .host = url_parts.host,
        .output_mutex = &output_mutex,
        .pool_mutex = &pool_mutex,
        .throttle_mutex = &throttle_mutex,
        .auto_bail = config.auto_bail,
        .auto_tune = config.auto_tune,
        .original_rate = config.rate,
        .last_tune_ns = std.atomic.Value(i64).init(0),
    };

    const vhostWorkerFn = struct {
        fn run(ctx: *VHostWorkerCtx) void {
            var request_buf: [65536]u8 = undefined;
            var response_buf: [1048576]u8 = undefined;
            var host_buf: [4096]u8 = undefined;

            while (!ctx.fuzz_stats.isDone()) {
                if (ctx.auto_bail or ctx.auto_tune) {
                    const snap = ctx.fuzz_stats.snapshot();
                    if (ctx.auto_bail and snap.sent > 100 and snap.errors * 4 > snap.sent) {
                        ctx.fuzz_stats.markDone();
                        return;
                    }
                    if (ctx.auto_tune and ctx.original_rate > 0 and snap.sent > 50) {
                        const now_ms: i64 = @intCast(@divTrunc(std.time.nanoTimestamp(), 1_000_000));
                        const last = ctx.last_tune_ns.load(.monotonic);
                        const cooldown_ms: i64 = @intCast(ctx.throttle.target_rate / 2 + 1);
                        if (now_ms - last > cooldown_ms) {
                            if (ctx.last_tune_ns.cmpxchgStrong(last, now_ms, .monotonic, .monotonic) == null) {
                                ctx.throttle_mutex.lock();
                                if (snap.errors * 4 > snap.sent) {
                                    ctx.throttle.adjustRate(ctx.original_rate / 2);
                                } else if (snap.errors * 10 < snap.sent and ctx.throttle.target_rate < ctx.original_rate) {
                                    ctx.throttle.adjustRate(ctx.original_rate);
                                }
                                ctx.throttle_mutex.unlock();
                            }
                        }
                    }
                }
                const batch_val = blk: {
                    ctx.throttle_mutex.lock();
                    defer ctx.throttle_mutex.unlock();
                    break :blk ctx.throttle.nextBatch();
                };
                var vi: u64 = 0;
                while (vi < batch_val.count) : (vi += 1) {
                    const entry = ctx.wl.nextWord() orelse return;
                    const word = entry.word;

                    const vhost = vhost_mod.buildHostHeader(word, ctx.host_template, &host_buf);
                    const start_ns = std.time.nanoTimestamp();

                    const req_data = vhost_mod.buildRawRequest(
                        &request_buf,
                        ctx.method,
                        ctx.path,
                        vhost,
                        &.{},
                    );
                    if (req_data.len == 0) {
                        ctx.fuzz_stats.addError();
                        continue;
                    }

                    ctx.fuzz_stats.addSent(1);

                    const slot = blk: {
                        ctx.pool_mutex.lock();
                        defer ctx.pool_mutex.unlock();
                        break :blk ctx.pool.acquire() orelse {
                            ctx.fuzz_stats.addError();
                            continue;
                        };
                    };

                    if (slot.state != .connected) {
                        ctx.pool.connect(slot) catch {
                            ctx.fuzz_stats.addError();
                            ctx.pool_mutex.lock();
                            ctx.pool.closeSlot(slot);
                            ctx.pool.release(slot);
                            ctx.pool_mutex.unlock();
                            continue;
                        };
                    }

                    ctx.pool.sendAll(slot, req_data) catch {
                        ctx.fuzz_stats.addError();
                        ctx.pool_mutex.lock();
                        ctx.pool.closeSlot(slot);
                        ctx.pool.release(slot);
                        ctx.pool_mutex.unlock();
                        continue;
                    };

                    const recv_len = ctx.pool.recvResponse(slot, &response_buf) catch {
                        ctx.fuzz_stats.addError();
                        ctx.pool_mutex.lock();
                        ctx.pool.closeSlot(slot);
                        ctx.pool.release(slot);
                        ctx.pool_mutex.unlock();
                        continue;
                    };

                    if (recv_len == 0) {
                        ctx.fuzz_stats.addError();
                        ctx.pool_mutex.lock();
                        ctx.pool.closeSlot(slot);
                        ctx.pool.release(slot);
                        ctx.pool_mutex.unlock();
                        continue;
                    }

                    const end_ns = std.time.nanoTimestamp();
                    const duration_ns: u64 = @intCast(@max(end_ns - start_ns, 0));
                    ctx.fuzz_stats.addRecv(1);
                    ctx.fuzz_stats.addBytes(recv_len);

                    const resp = http_engine.HttpResponse.parse(response_buf[0..recv_len]) catch {
                        ctx.fuzz_stats.addError();
                        ctx.pool_mutex.lock();
                        ctx.pool.release(slot);
                        ctx.pool_mutex.unlock();
                        continue;
                    };

                    ctx.fuzz_stats.recordStatus(resp.status);

                    {
                        ctx.pool_mutex.lock();
                        defer ctx.pool_mutex.unlock();
                        if (!resp.keep_alive) {
                            ctx.pool.closeSlot(slot);
                        } else {
                            slot.requests_on_conn += 1;
                        }
                        ctx.pool.release(slot);
                    }

                    if (ctx.baseline.isDifferent(resp.status, resp.body.len, resp.word_count, resp.line_count)) {
                        ctx.fuzz_stats.addMatch();
                        const result = matcher_mod.FuzzResult{
                            .url = vhost,
                            .status = resp.status,
                            .size = resp.body.len,
                            .words = resp.word_count,
                            .lines = resp.line_count,
                            .content_type = resp.content_type orelse "",
                            .redirect_url = resp.location orelse "",
                            .duration_ns = duration_ns,
                        };
                        ctx.output_mutex.lock();
                        ctx.output_writer.writeResult(&result) catch {};
                        ctx.output_writer.flush() catch {};
                        ctx.output_mutex.unlock();
                    } else {
                        ctx.fuzz_stats.addFiltered();
                    }
                }
                if (batch_val.sleep_ns > 0) std.time.sleep(batch_val.sleep_ns);
            }
        }
    }.run;

    var threads: [256]std.Thread = undefined;
    const thread_count: usize = @min(config.threads, 256);

    for (0..thread_count) |ti| {
        threads[ti] = std.Thread.spawn(.{}, vhostWorkerFn, .{&vctx}) catch break;
    }
    for (0..thread_count) |ti| {
        threads[ti].join();
    }

    fuzz_stats.markDone();
    progress_bar.stop();

    const snap = fuzz_stats.snapshot();
    try out_writer.writeFooter(.{
        .requests_sent = snap.sent,
        .matches_found = snap.matches,
        .filtered = snap.filtered,
        .errors = snap.errors,
        .duration_ms = @intFromFloat(snap.elapsed_secs * 1000.0),
    });
    try out_writer.flush();
}

fn runFuzzMode(allocator: Allocator, config: *cli.Config) !void {
    const stderr = std.io.getStdErr().writer();

    if (!fuzz_mod.validateFuzzKeyword(config.url, config.headers.items, config.post_data)) {
        stderr.writeAll("error: FUZZ keyword not found in URL, headers or POST data\n") catch {};
        std.process.exit(1);
    }

    const placements = fuzz_mod.detectFuzzPlacements(config.url, config.headers.items, config.post_data);
    if (!config.quiet and !config.silent) {
        stderr.writeAll("  FUZZ locations: ") catch {};
        for (0..placements.count) |pi| {
            if (pi > 0) stderr.writeAll(", ") catch {};
            stderr.print("{s}", .{@tagName(placements.locations[pi])}) catch {};
        }
        stderr.writeAll("\n") catch {};
    }

    try runDirMode(allocator, config);
}

fn runDnsMode(allocator: Allocator, config: *cli.Config) !void {
    const stderr = std.io.getStdErr().writer();

    const qtype = dns_mod.QueryType.fromStr(config.dns_type) orelse {
        stderr.print("error: unsupported DNS type '{s}' (use A, AAAA, CNAME, TXT)\n", .{config.dns_type}) catch {};
        std.process.exit(1);
    };

    var wl = wordlist_mod.Wordlist.init(allocator, config.wordlist_path, &.{}) catch {
        stderr.writeAll("error: failed to load wordlist\n") catch {};
        std.process.exit(1);
    };
    defer wl.deinit();

    if (config.shuffle) wl.enableShuffle(config.seed);
    if (config.shard_total > 1) wl.enableShard(config.shard_id, config.shard_total);

    const total = wl.totalRequests();
    if (!config.quiet and !config.silent) {
        cli.printConfigSummary(config, stderr);
        stderr.print("  Domain: {s}\n", .{config.domain}) catch {};
        stderr.print("  Resolvers: {s}\n", .{config.resolvers}) catch {};
        stderr.print("  Record type: {s}\n", .{qtype.name()}) catch {};
        stderr.print("  Requests: {d}\n\n", .{total}) catch {};
    }

    // Parse resolvers
    var resolver_addrs: [32]std.net.Address = undefined;
    var resolver_count: usize = 0;
    {
        var rest: []const u8 = config.resolvers;
        while (rest.len > 0 and resolver_count < 32) {
            const comma = std.mem.indexOfScalar(u8, rest, ',') orelse rest.len;
            const ip = std.mem.trim(u8, rest[0..comma], " ");
            if (ip.len > 0) {
                resolver_addrs[resolver_count] = std.net.Address.resolveIp(ip, 53) catch {
                    stderr.print("warning: invalid resolver '{s}', skipping\n", .{ip}) catch {};
                    rest = if (comma < rest.len) rest[comma + 1 ..] else &.{};
                    continue;
                };
                resolver_count += 1;
            }
            rest = if (comma < rest.len) rest[comma + 1 ..] else &.{};
        }
    }
    if (resolver_count == 0) {
        stderr.writeAll("error: no valid resolvers configured\n") catch {};
        std.process.exit(1);
    }

    var out_writer = output_mod.OutputWriter.init(
        allocator,
        config.output_path,
        switch (config.output_format) {
            .normal => .normal,
            .json => .json,
            .ndjson => .ndjson,
            .csv => .csv,
        },
    ) catch {
        stderr.writeAll("error: failed to open output file\n") catch {};
        std.process.exit(1);
    };
    defer out_writer.deinit();
    try out_writer.writeDnsHeader();

    var fuzz_stats = stats_mod.FuzzStats.init(total);
    var throttle = throttle_mod.Throttle.init(config.rate);
    var output_mutex = std.Thread.Mutex{};
    var throttle_mutex = std.Thread.Mutex{};

    checkpoint_mod.installSignalHandler(&fuzz_stats);

    // Wildcard detection (subnet-based: /16 for IPv4, /32 for IPv6)
    var wildcard_prefixes: [8][20]u8 = undefined;
    var wildcard_prefix_lens: [8]u8 = undefined;
    var wildcard_count: usize = 0;

    if (!config.no_calibrate) {
        if (!config.quiet and !config.silent) {
            stderr.writeAll("  Detecting wildcard DNS...\n") catch {};
        }
        wildcard_count = detectWildcardDns(
            config.domain,
            qtype,
            resolver_addrs[0],
            config.timeout_ms,
            &wildcard_prefixes,
            &wildcard_prefix_lens,
        );
        if (wildcard_count > 0 and !config.quiet and !config.silent) {
            stderr.writeAll("  Wildcard detected! Filtering matching subnet.\n\n") catch {};
        } else if (!config.quiet and !config.silent) {
            stderr.writeAll("  No wildcard detected.\n\n") catch {};
        }
    }

    var progress_bar = progress_mod.ProgressBar.init(&fuzz_stats, config.quiet or config.silent);
    _ = progress_bar.start() catch {};

    const DnsWorkerCtx = struct {
        wl: *wordlist_mod.Wordlist,
        fuzz_stats: *stats_mod.FuzzStats,
        throttle: *throttle_mod.Throttle,
        output_writer: *output_mod.OutputWriter,
        output_mutex: *std.Thread.Mutex,
        throttle_mutex: *std.Thread.Mutex,
        domain: []const u8,
        qtype: dns_mod.QueryType,
        resolvers: []const std.net.Address,
        timeout_ms: u32,
        wildcard_prefixes: *const [8][20]u8,
        wildcard_prefix_lens: *const [8]u8,
        wildcard_count: usize,
        resolver_idx: std.atomic.Value(u32),
        auto_bail: bool,
        auto_tune: bool,
        original_rate: u64,
        last_tune_ns: std.atomic.Value(i64),
    };

    var dns_ctx = DnsWorkerCtx{
        .wl = &wl,
        .fuzz_stats = &fuzz_stats,
        .throttle = &throttle,
        .output_writer = &out_writer,
        .output_mutex = &output_mutex,
        .throttle_mutex = &throttle_mutex,
        .domain = config.domain,
        .qtype = qtype,
        .resolvers = resolver_addrs[0..resolver_count],
        .timeout_ms = config.timeout_ms,
        .wildcard_prefixes = &wildcard_prefixes,
        .wildcard_prefix_lens = &wildcard_prefix_lens,
        .wildcard_count = wildcard_count,
        .resolver_idx = std.atomic.Value(u32).init(0),
        .auto_bail = config.auto_bail,
        .auto_tune = config.auto_tune,
        .original_rate = config.rate,
        .last_tune_ns = std.atomic.Value(i64).init(0),
    };

    const dnsWorkerFn = struct {
        fn run(ctx: *DnsWorkerCtx) void {
            const sock = posix.socket(
                posix.AF.INET,
                posix.SOCK.DGRAM | posix.SOCK.CLOEXEC,
                0,
            ) catch return;
            defer posix.close(sock);

            const tv = posix.timeval{
                .sec = @intCast(ctx.timeout_ms / 1000),
                .usec = @intCast(@as(u32, ctx.timeout_ms % 1000) * 1000),
            };
            posix.setsockopt(sock, posix.SOL.SOCKET, posix.SO.RCVTIMEO, std.mem.asBytes(&tv)) catch {};

            var fqdn_buf: [512]u8 = undefined;
            var resp_buf: [512]u8 = undefined;
            var id_counter: u16 = @truncate(@as(u64, @intCast(std.time.nanoTimestamp() & 0xFFFF)));

            while (!ctx.fuzz_stats.isDone()) {
                if (ctx.auto_bail or ctx.auto_tune) {
                    const snap = ctx.fuzz_stats.snapshot();
                    if (ctx.auto_bail and snap.sent > 100 and snap.errors * 4 > snap.sent) {
                        ctx.fuzz_stats.markDone();
                        return;
                    }
                    if (ctx.auto_tune and ctx.original_rate > 0 and snap.sent > 50) {
                        const now_ms: i64 = @intCast(@divTrunc(std.time.nanoTimestamp(), 1_000_000));
                        const last = ctx.last_tune_ns.load(.monotonic);
                        const cooldown_ms: i64 = @intCast(ctx.timeout_ms / 2);
                        if (now_ms - last > cooldown_ms) {
                            if (ctx.last_tune_ns.cmpxchgStrong(last, now_ms, .monotonic, .monotonic) == null) {
                                ctx.throttle_mutex.lock();
                                if (snap.errors * 4 > snap.sent) {
                                    ctx.throttle.adjustRate(ctx.original_rate / 2);
                                } else if (snap.errors * 10 < snap.sent and ctx.throttle.target_rate < ctx.original_rate) {
                                    ctx.throttle.adjustRate(ctx.original_rate);
                                }
                                ctx.throttle_mutex.unlock();
                            }
                        }
                    }
                }
                const batch = blk: {
                    ctx.throttle_mutex.lock();
                    defer ctx.throttle_mutex.unlock();
                    break :blk ctx.throttle.nextBatch();
                };
                var i: u64 = 0;
                while (i < batch.count) : (i += 1) {
                    const entry = ctx.wl.nextWord() orelse return;
                    const word = entry.word;

                    // Build FQDN: word.domain
                    if (word.len + 1 + ctx.domain.len >= fqdn_buf.len) continue;
                    @memcpy(fqdn_buf[0..word.len], word);
                    fqdn_buf[word.len] = '.';
                    @memcpy(fqdn_buf[word.len + 1 ..][0..ctx.domain.len], ctx.domain);
                    const fqdn = fqdn_buf[0 .. word.len + 1 + ctx.domain.len];

                    id_counter +%= 1;
                    const rid = id_counter;

                    // Round-robin resolver
                    const ridx = ctx.resolver_idx.fetchAdd(1, .monotonic) % @as(u32, @intCast(ctx.resolvers.len));
                    const resolver = ctx.resolvers[ridx];

                    const start_ns = std.time.nanoTimestamp();
                    ctx.fuzz_stats.addSent(1);

                    const resp = resp_blk: {
                        _ = dns_mod.sendQuery(sock, resolver, fqdn, ctx.qtype, rid) catch {
                            ctx.fuzz_stats.addError();
                            continue;
                        };
                        break :resp_blk dns_mod.recvResponse(sock, &resp_buf) catch {
                            if (ctx.resolvers.len > 1) {
                                const ridx2 = ctx.resolver_idx.fetchAdd(1, .monotonic) % @as(u32, @intCast(ctx.resolvers.len));
                                _ = dns_mod.sendQuery(sock, ctx.resolvers[ridx2], fqdn, ctx.qtype, rid) catch {
                                    ctx.fuzz_stats.addError();
                                    continue;
                                };
                                break :resp_blk dns_mod.recvResponse(sock, &resp_buf) catch {
                                    ctx.fuzz_stats.addError();
                                    continue;
                                };
                            }
                            ctx.fuzz_stats.addError();
                            continue;
                        };
                    };

                    const end_ns = std.time.nanoTimestamp();
                    const duration_ns: u64 = @intCast(@max(end_ns - start_ns, 0));
                    ctx.fuzz_stats.addRecv(1);

                    if (resp.isNxDomain() or !resp.hasAnswers()) {
                        ctx.fuzz_stats.addFiltered();
                        continue;
                    }

                    // Check wildcard filter (IP + TTL match) and bogon IPs
                    for (resp.answerSlice()) |rec| {
                        const data = rec.dataSlice();

                        // Filter bogon IPs (resolver-blocked domains return 0.0.0.0 or 127.x.x.x)
                        if (rec.rtype == 1) {
                            if (std.mem.eql(u8, data, "0.0.0.0") or
                                std.mem.startsWith(u8, data, "127."))
                            {
                                ctx.fuzz_stats.addFiltered();
                                continue;
                            }
                        }
                        if (rec.rtype == 28) {
                            if (std.mem.eql(u8, data, "0:0:0:0:0:0:0:0")) {
                                ctx.fuzz_stats.addFiltered();
                                continue;
                            }
                        }

                        var is_wildcard = false;
                        for (0..ctx.wildcard_count) |wi| {
                            const wpfx = ctx.wildcard_prefixes[wi][0..ctx.wildcard_prefix_lens[wi]];
                            if (std.mem.startsWith(u8, data, wpfx)) {
                                is_wildcard = true;
                                break;
                            }
                        }
                        if (is_wildcard) continue;

                        const rtype_name = (dns_mod.QueryType.fromStr(
                            if (rec.rtype == 1) "A" else if (rec.rtype == 28) "AAAA" else if (rec.rtype == 5) "CNAME" else if (rec.rtype == 16) "TXT" else "?",
                        ) orelse dns_mod.QueryType.A).name();

                        ctx.fuzz_stats.addMatch();
                        const result = output_mod.DnsResult{
                            .domain = fqdn,
                            .record_type = rtype_name,
                            .record_data = data,
                            .ttl = rec.ttl,
                            .duration_ns = duration_ns,
                        };
                        ctx.output_mutex.lock();
                        ctx.output_writer.writeDnsResult(&result) catch {};
                        ctx.output_writer.flush() catch {};
                        ctx.output_mutex.unlock();
                    }
                }
                if (batch.sleep_ns > 0) std.time.sleep(batch.sleep_ns);
            }
        }
    }.run;

    var threads: [256]std.Thread = undefined;
    const thread_count: usize = @min(config.threads, 256);

    for (0..thread_count) |ti| {
        threads[ti] = std.Thread.spawn(.{}, dnsWorkerFn, .{&dns_ctx}) catch break;
    }
    for (0..thread_count) |ti| {
        threads[ti].join();
    }

    const interrupted = fuzz_stats.isDone();
    fuzz_stats.markDone();
    progress_bar.stop();

    if (interrupted) {
        var checkpoint = checkpoint_mod.Checkpoint.init(allocator, config.resume_path, &fuzz_stats);
        checkpoint.save(.{
            .url = config.domain,
            .wordlist_path = config.wordlist_path,
            .mode = "dns",
            .wordlist_offset = wl.currentOffset(),
            .requests_sent = fuzz_stats.snapshot().sent,
            .matches_found = fuzz_stats.snapshot().matches,
            .errors = fuzz_stats.snapshot().errors,
            .extensions = &.{},
            .timestamp = std.time.timestamp(),
        }) catch {};
        if (!config.quiet and !config.silent) {
            stderr.print("\n  Interrupted! Resume with --resume\n", .{}) catch {};
        }
    }

    const snap = fuzz_stats.snapshot();
    try out_writer.writeFooter(.{
        .requests_sent = snap.sent,
        .matches_found = snap.matches,
        .filtered = snap.filtered,
        .errors = snap.errors,
        .duration_ms = @intFromFloat(snap.elapsed_secs * 1000.0),
    });
    try out_writer.flush();
}

fn detectWildcardDns(
    domain: []const u8,
    qtype: dns_mod.QueryType,
    resolver: std.net.Address,
    timeout_ms: u32,
    out_prefixes: *[8][20]u8,
    out_prefix_lens: *[8]u8,
) usize {
    const sock = posix.socket(posix.AF.INET, posix.SOCK.DGRAM | posix.SOCK.CLOEXEC, 0) catch return 0;
    defer posix.close(sock);

    const tv = posix.timeval{
        .sec = @intCast(timeout_ms / 1000),
        .usec = @intCast(@as(u32, timeout_ms % 1000) * 1000),
    };
    posix.setsockopt(sock, posix.SOL.SOCKET, posix.SO.RCVTIMEO, std.mem.asBytes(&tv)) catch {};

    const probes = [_][]const u8{ "xr4k9m2p7q", "z8b3n5w1y6", "j7f2h9d4s0", "m6t1v8c3a5" };
    var prefix_count: usize = 0;

    for (probes) |prefix| {
        var fqdn_buf: [512]u8 = undefined;
        if (prefix.len + 1 + domain.len >= fqdn_buf.len) continue;
        @memcpy(fqdn_buf[0..prefix.len], prefix);
        fqdn_buf[prefix.len] = '.';
        @memcpy(fqdn_buf[prefix.len + 1 ..][0..domain.len], domain);
        const fqdn = fqdn_buf[0 .. prefix.len + 1 + domain.len];

        _ = dns_mod.sendQuery(sock, resolver, fqdn, qtype, 0xFFFE) catch continue;

        var resp_buf: [512]u8 = undefined;
        const resp = dns_mod.recvResponse(sock, &resp_buf) catch continue;

        if (resp.isNxDomain() or !resp.hasAnswers()) continue;

        for (resp.answerSlice()) |rec| {
            if (prefix_count >= 8) break;
            const data = rec.dataSlice();
            const net_prefix = extractNetPrefix(data) orelse continue;

            var dup = false;
            for (0..prefix_count) |ei| {
                if (std.mem.eql(u8, out_prefixes[ei][0..out_prefix_lens[ei]], net_prefix)) {
                    dup = true;
                    break;
                }
            }
            if (!dup) {
                @memcpy(out_prefixes[prefix_count][0..net_prefix.len], net_prefix);
                out_prefix_lens[prefix_count] = @intCast(net_prefix.len);
                prefix_count += 1;
            }
        }
    }

    return prefix_count;
}

/// Extract /16 network prefix from formatted IP string.
/// "216.150.16.193" -> "216.150." | "2001:db8:1:2:..." -> "2001:db8:"
fn extractNetPrefix(ip: []const u8) ?[]const u8 {
    // IPv4: find second dot -> prefix is "X.Y."
    if (ip.len > 0 and ip[0] >= '0' and ip[0] <= '9') {
        var dots: usize = 0;
        for (ip, 0..) |c, i| {
            if (c == '.') {
                dots += 1;
                if (dots == 2) return ip[0 .. i + 1];
            }
        }
    }
    // IPv6: find second colon -> prefix is "X:Y:"
    var colons: usize = 0;
    for (ip, 0..) |c, i| {
        if (c == ':') {
            colons += 1;
            if (colons == 2) return ip[0 .. i + 1];
        }
    }
    return null;
}
