const std = @import("std");
const matcher = @import("filters/matcher.zig");

const FuzzResult = matcher.FuzzResult;
const Allocator = std.mem.Allocator;

pub const OutputFormat = enum { normal, json, ndjson, csv };

pub const DnsResult = struct {
    domain: []const u8,
    record_type: []const u8,
    record_data: []const u8,
    ttl: u32,
    duration_ns: u64,
};

pub const FuzzSnapshot = struct {
    requests_sent: u64 = 0,
    matches_found: u64 = 0,
    filtered: u64 = 0,
    errors: u64 = 0,
    duration_ms: u64 = 0,
};

const Writer = std.io.BufferedWriter(4096, std.fs.File.Writer);

pub const OutputWriter = struct {
    bw: Writer,
    file: std.fs.File,
    format: OutputFormat,
    owns_file: bool,
    first_json: bool,
    color: bool,

    pub fn init(allocator: Allocator, path: []const u8, format: OutputFormat) !OutputWriter {
        _ = allocator;
        const is_stdout = path.len == 0;
        const file = if (is_stdout)
            std.io.getStdOut()
        else
            try std.fs.cwd().createFile(path, .{});

        const color = is_stdout and format == .normal and std.io.getStdOut().supportsAnsiEscapeCodes();

        return .{
            .bw = std.io.bufferedWriter(file.writer()),
            .file = file,
            .format = format,
            .owns_file = !is_stdout,
            .first_json = true,
            .color = color,
        };
    }

    pub fn writeHeader(self: *OutputWriter) !void {
        const w = self.bw.writer();
        switch (self.format) {
            .json => try w.writeAll("[\n"),
            .csv => try w.writeAll("status,size,words,lines,url,content_type,redirect,duration_ms\n"),
            .normal => {
                if (self.color) {
                    try w.writeAll("\x1b[1mSTATUS  SIZE       WORDS   LINES   PATH\x1b[0m\n");
                } else {
                    try w.writeAll("STATUS  SIZE       WORDS   LINES   PATH\n");
                }
            },
            .ndjson => {},
        }
    }

    pub fn writeResult(self: *OutputWriter, result: *const FuzzResult) !void {
        switch (self.format) {
            .normal => try self.writeNormal(result),
            .json => try self.writeJson(result),
            .ndjson => try self.writeNdjson(result),
            .csv => try self.writeCsv(result),
        }
    }

    pub fn writeFooter(self: *OutputWriter, stats: FuzzSnapshot) !void {
        const w = self.bw.writer();
        switch (self.format) {
            .json => {
                try w.writeAll("\n],\n");
                try w.print(
                    \\"summary":{{"requests":{d},"matches":{d},"filtered":{d},"errors":{d},"duration_ms":{d}}}
                , .{ stats.requests_sent, stats.matches_found, stats.filtered, stats.errors, stats.duration_ms });
                try w.writeAll("\n");
            },
            .normal => {
                try w.writeByte('\n');
                if (self.color) {
                    try w.print("\x1b[1mCompleted:\x1b[0m {d} matches in {d}ms ({d} requests, {d} errors)\n", .{
                        stats.matches_found, stats.duration_ms, stats.requests_sent, stats.errors,
                    });
                } else {
                    try w.print("Completed: {d} matches in {d}ms ({d} requests, {d} errors)\n", .{
                        stats.matches_found, stats.duration_ms, stats.requests_sent, stats.errors,
                    });
                }
            },
            .ndjson, .csv => {},
        }
    }

    pub fn flush(self: *OutputWriter) !void {
        try self.bw.flush();
    }

    pub fn deinit(self: *OutputWriter) void {
        self.bw.flush() catch {};
        if (self.owns_file) self.file.close();
    }

    pub fn writeDnsResult(self: *OutputWriter, r: *const DnsResult) !void {
        switch (self.format) {
            .normal => try self.writeDnsNormal(r),
            .json => try self.writeDnsJson(r),
            .ndjson => try self.writeDnsNdjson(r),
            .csv => try self.writeDnsCsv(r),
        }
    }

    pub fn writeDnsHeader(self: *OutputWriter) !void {
        const w = self.bw.writer();
        switch (self.format) {
            .json => try w.writeAll("[\n"),
            .csv => try w.writeAll("domain,type,data,ttl,duration_ms\n"),
            .normal => {
                if (self.color) {
                    try w.writeAll("\x1b[1mDOMAIN                                   TYPE   DATA\x1b[0m\n");
                } else {
                    try w.writeAll("DOMAIN                                   TYPE   DATA\n");
                }
            },
            .ndjson => {},
        }
    }

    // -----------------------------------------------------------------------
    // Format-specific writers
    // -----------------------------------------------------------------------

    fn writeNormal(self: *OutputWriter, r: *const FuzzResult) !void {
        const w = self.bw.writer();

        if (self.color) {
            const color_code = statusColor(r.status);
            try w.print("{s}{d:<6}\x1b[0m  {d:<9}  {d:<6}  {d:<6}  {s}", .{
                color_code, r.status, r.size, r.words, r.lines, r.url,
            });
        } else {
            try w.print("{d:<6}  {d:<9}  {d:<6}  {d:<6}  {s}", .{
                r.status, r.size, r.words, r.lines, r.url,
            });
        }

        if (r.redirect_url.len > 0) {
            try w.print(" -> {s}", .{r.redirect_url});
        }
        try w.writeByte('\n');
    }

    fn writeJson(self: *OutputWriter, r: *const FuzzResult) !void {
        const w = self.bw.writer();
        if (!self.first_json) {
            try w.writeAll(",\n");
        }
        self.first_json = false;

        try w.writeAll("  {\"url\":\"");
        writeJsonEscaped(w, r.url);
        try w.print("\",\"status\":{d},\"size\":{d},\"words\":{d},\"lines\":{d}", .{
            r.status, r.size, r.words, r.lines,
        });

        if (r.content_type.len > 0) {
            try w.writeAll(",\"content_type\":\"");
            writeJsonEscaped(w, r.content_type);
            try w.writeByte('"');
        }
        if (r.redirect_url.len > 0) {
            try w.writeAll(",\"redirect\":\"");
            writeJsonEscaped(w, r.redirect_url);
            try w.writeByte('"');
        }

        try w.print(",\"duration_ms\":{d}}}", .{r.duration_ns / std.time.ns_per_ms});
    }

    fn writeNdjson(self: *OutputWriter, r: *const FuzzResult) !void {
        const w = self.bw.writer();

        try w.writeAll("{\"url\":\"");
        writeJsonEscaped(w, r.url);
        try w.print("\",\"status\":{d},\"size\":{d},\"words\":{d},\"lines\":{d}", .{
            r.status, r.size, r.words, r.lines,
        });

        if (r.content_type.len > 0) {
            try w.writeAll(",\"content_type\":\"");
            writeJsonEscaped(w, r.content_type);
            try w.writeByte('"');
        }
        if (r.redirect_url.len > 0) {
            try w.writeAll(",\"redirect\":\"");
            writeJsonEscaped(w, r.redirect_url);
            try w.writeByte('"');
        }

        try w.print(",\"duration_ms\":{d}}}\n", .{r.duration_ns / std.time.ns_per_ms});
    }

    fn writeCsv(self: *OutputWriter, r: *const FuzzResult) !void {
        const w = self.bw.writer();
        try w.print("{d},{d},{d},{d},", .{ r.status, r.size, r.words, r.lines });
        try writeCsvField(w, r.url);
        try w.writeByte(',');
        try writeCsvField(w, r.content_type);
        try w.writeByte(',');
        try writeCsvField(w, r.redirect_url);
        try w.print(",{d}\n", .{r.duration_ns / std.time.ns_per_ms});
    }

    fn writeDnsNormal(self: *OutputWriter, r: *const DnsResult) !void {
        const w = self.bw.writer();
        if (self.color) {
            try w.print("\x1b[32m{s:<40}\x1b[0m [{s:<5}] {s}\n", .{ r.domain, r.record_type, r.record_data });
        } else {
            try w.print("{s:<40} [{s:<5}] {s}\n", .{ r.domain, r.record_type, r.record_data });
        }
    }

    fn writeDnsJson(self: *OutputWriter, r: *const DnsResult) !void {
        const w = self.bw.writer();
        if (!self.first_json) try w.writeAll(",\n");
        self.first_json = false;
        try w.writeAll("  {\"domain\":\"");
        writeJsonEscaped(w, r.domain);
        try w.writeAll("\",\"type\":\"");
        writeJsonEscaped(w, r.record_type);
        try w.writeAll("\",\"data\":\"");
        writeJsonEscaped(w, r.record_data);
        try w.print("\",\"ttl\":{d},\"duration_ms\":{d}}}", .{ r.ttl, r.duration_ns / std.time.ns_per_ms });
    }

    fn writeDnsNdjson(self: *OutputWriter, r: *const DnsResult) !void {
        const w = self.bw.writer();
        try w.writeAll("{\"domain\":\"");
        writeJsonEscaped(w, r.domain);
        try w.writeAll("\",\"type\":\"");
        writeJsonEscaped(w, r.record_type);
        try w.writeAll("\",\"data\":\"");
        writeJsonEscaped(w, r.record_data);
        try w.print("\",\"ttl\":{d},\"duration_ms\":{d}}}\n", .{ r.ttl, r.duration_ns / std.time.ns_per_ms });
    }

    fn writeDnsCsv(self: *OutputWriter, r: *const DnsResult) !void {
        const w = self.bw.writer();
        try writeCsvField(w, r.domain);
        try w.writeByte(',');
        try writeCsvField(w, r.record_type);
        try w.writeByte(',');
        try writeCsvField(w, r.record_data);
        try w.print(",{d},{d}\n", .{ r.ttl, r.duration_ns / std.time.ns_per_ms });
    }
};

fn statusColor(code: u16) []const u8 {
    return switch (code / 100) {
        2 => "\x1b[32m", // green
        3 => "\x1b[36m", // cyan
        4 => "\x1b[33m", // yellow
        5 => "\x1b[31m", // red
        else => "\x1b[0m",
    };
}

fn writeJsonEscaped(w: anytype, s: []const u8) void {
    for (s) |c| {
        switch (c) {
            '"' => w.writeAll("\\\"") catch return,
            '\\' => w.writeAll("\\\\") catch return,
            '\n' => w.writeAll("\\n") catch return,
            '\r' => w.writeAll("\\r") catch return,
            '\t' => w.writeAll("\\t") catch return,
            else => {
                if (c < 0x20) {
                    w.print("\\u{x:0>4}", .{c}) catch return;
                } else {
                    w.writeByte(c) catch return;
                }
            },
        }
    }
}

fn writeCsvField(w: anytype, field: []const u8) !void {
    const needs_quote = std.mem.indexOfAny(u8, field, ",\"\n\r") != null;
    if (needs_quote) {
        try w.writeByte('"');
        for (field) |c| {
            if (c == '"') try w.writeByte('"');
            try w.writeByte(c);
        }
        try w.writeByte('"');
    } else {
        try w.writeAll(field);
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "json escaping" {
    var buf: [256]u8 = undefined;
    var fbs = std.io.fixedBufferStream(&buf);
    writeJsonEscaped(fbs.writer(), "hello \"world\"\ntest\\path");
    const written = fbs.getWritten();
    try std.testing.expectEqualStrings("hello \\\"world\\\"\\ntest\\\\path", written);
}

test "csv field quoting" {
    var buf: [256]u8 = undefined;
    var fbs = std.io.fixedBufferStream(&buf);
    try writeCsvField(fbs.writer(), "hello,world");
    try std.testing.expectEqualStrings("\"hello,world\"", fbs.getWritten());
}

test "csv field no quoting needed" {
    var buf: [256]u8 = undefined;
    var fbs = std.io.fixedBufferStream(&buf);
    try writeCsvField(fbs.writer(), "simple");
    try std.testing.expectEqualStrings("simple", fbs.getWritten());
}

test "csv field with quotes in value" {
    var buf: [256]u8 = undefined;
    var fbs = std.io.fixedBufferStream(&buf);
    try writeCsvField(fbs.writer(), "say \"hi\"");
    try std.testing.expectEqualStrings("\"say \"\"hi\"\"\"", fbs.getWritten());
}
