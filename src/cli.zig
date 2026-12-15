const std = @import("std");

pub const version = "0.4.1";

pub const Mode = enum {
    dir,
    vhost,
    dns,
    fuzz,

    pub fn fromStr(s: []const u8) ?Mode {
        if (std.mem.eql(u8, s, "dir")) return .dir;
        if (std.mem.eql(u8, s, "vhost")) return .vhost;
        if (std.mem.eql(u8, s, "dns")) return .dns;
        if (std.mem.eql(u8, s, "fuzz")) return .fuzz;
        return null;
    }
};

pub const OutputFormat = enum {
    normal,
    json,
    ndjson,
    csv,

    pub fn fromStr(s: []const u8) ?OutputFormat {
        if (std.mem.eql(u8, s, "normal")) return .normal;
        if (std.mem.eql(u8, s, "json")) return .json;
        if (std.mem.eql(u8, s, "ndjson")) return .ndjson;
        if (std.mem.eql(u8, s, "csv")) return .csv;
        return null;
    }
};

pub const Config = struct {
    mode: Mode = .dir,
    url: []const u8 = "",
    domain: []const u8 = "",
    wordlist_path: []const u8 = "",
    extensions: std.ArrayList([]const u8),
    method: []const u8 = "GET",
    headers: std.ArrayList([]const u8),
    post_data: []const u8 = "",
    user_agent: []const u8 = "ZatchBuster/" ++ version,
    cookies: []const u8 = "",
    insecure: bool = true,
    follow_redirects: bool = false,
    timeout_ms: u32 = 5000,
    proxy: []const u8 = "",
    threads: u16 = 4,
    recursive: bool = false,
    depth: u16 = 3,
    no_calibrate: bool = false,
    discover_backup: bool = false,
    add_slash: bool = false,
    force_recursion: bool = false,
    rate: u64 = 0,
    auto_tune: bool = false,
    auto_bail: bool = false,
    match_codes: std.ArrayList(u16),
    filter_codes: std.ArrayList(u16),
    match_sizes: std.ArrayList(u64),
    filter_sizes: std.ArrayList(u64),
    match_words: std.ArrayList(u64),
    filter_words: std.ArrayList(u64),
    match_lines: std.ArrayList(u64),
    filter_lines: std.ArrayList(u64),
    filter_regex: []const u8 = "",
    extractors_enabled: bool = false,
    output_path: []const u8 = "",
    output_format: OutputFormat = .normal,
    silent: bool = false,
    quiet: bool = false,
    no_color: bool = false,
    shard_id: u16 = 0,
    shard_total: u16 = 1,
    shuffle: bool = false,
    seed: u64 = 0,
    resume_path: []const u8 = "",
    // dns-specific
    resolvers: []const u8 = "1.1.1.1,8.8.8.8",
    dns_type: []const u8 = "A",

    pub fn init(allocator: std.mem.Allocator) Config {
        var cfg = Config{
            .extensions = std.ArrayList([]const u8).init(allocator),
            .headers = std.ArrayList([]const u8).init(allocator),
            .match_codes = std.ArrayList(u16).init(allocator),
            .filter_codes = std.ArrayList(u16).init(allocator),
            .match_sizes = std.ArrayList(u64).init(allocator),
            .filter_sizes = std.ArrayList(u64).init(allocator),
            .match_words = std.ArrayList(u64).init(allocator),
            .filter_words = std.ArrayList(u64).init(allocator),
            .match_lines = std.ArrayList(u64).init(allocator),
            .filter_lines = std.ArrayList(u64).init(allocator),
        };

        cfg.threads = @intCast(std.Thread.getCpuCount() catch 4);
        if (cfg.threads == 0) cfg.threads = 4;

        return cfg;
    }

    pub fn deinit(self: *Config) void {
        self.extensions.deinit();
        self.headers.deinit();
        self.match_codes.deinit();
        self.filter_codes.deinit();
        self.match_sizes.deinit();
        self.filter_sizes.deinit();
        self.match_words.deinit();
        self.filter_words.deinit();
        self.match_lines.deinit();
        self.filter_lines.deinit();
    }

    pub fn effectiveMatchCodes(self: *const Config) []const u16 {
        if (self.match_codes.items.len > 0) return self.match_codes.items;
        return &default_match_codes;
    }
};

const default_match_codes = [_]u16{ 200, 204, 301, 302, 307, 401, 403 };

pub const ParseError = error{
    MissingMode,
    InvalidMode,
    MissingTarget,
    MissingDomain,
    MissingWordlist,
    WordlistNotFound,
    InvalidStatusCode,
    InvalidSize,
    InvalidCount,
    InvalidShard,
    InvalidThreads,
    InvalidTimeout,
    InvalidRate,
    InvalidSeed,
    InvalidDepth,
    InvalidOutputFormat,
    UnknownFlag,
    MissingArgValue,
    ConflictingFilters,
};

pub fn parse(allocator: std.mem.Allocator) (ParseError || std.mem.Allocator.Error)!Config {
    var config = Config.init(allocator);
    errdefer config.deinit();

    var args = std.process.args();
    _ = args.skip();

    const mode_arg = args.next() orelse {
        printUsage();
        return ParseError.MissingMode;
    };

    if (std.mem.eql(u8, mode_arg, "-h") or std.mem.eql(u8, mode_arg, "--help")) {
        printUsage();
        return ParseError.MissingMode;
    }

    config.mode = Mode.fromStr(mode_arg) orelse return ParseError.InvalidMode;

    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "-h") or std.mem.eql(u8, arg, "--help")) {
            printUsage();
            return ParseError.MissingMode;

            // Target
        } else if (std.mem.eql(u8, arg, "-u")) {
            config.url = args.next() orelse return ParseError.MissingArgValue;
        } else if (std.mem.eql(u8, arg, "-d")) {
            config.domain = args.next() orelse return ParseError.MissingArgValue;

            // Input
        } else if (std.mem.eql(u8, arg, "-w")) {
            config.wordlist_path = args.next() orelse return ParseError.MissingArgValue;
        } else if (std.mem.eql(u8, arg, "-x")) {
            const val = args.next() orelse return ParseError.MissingArgValue;
            try parseCommaSeparatedStr(&config.extensions, val);

            // HTTP
        } else if (std.mem.eql(u8, arg, "-X")) {
            config.method = args.next() orelse return ParseError.MissingArgValue;
        } else if (std.mem.eql(u8, arg, "-H")) {
            const val = args.next() orelse return ParseError.MissingArgValue;
            try config.headers.append(val);
        } else if (std.mem.eql(u8, arg, "-d-post") or std.mem.eql(u8, arg, "--data")) {
            config.post_data = args.next() orelse return ParseError.MissingArgValue;
        } else if (std.mem.eql(u8, arg, "-a") or std.mem.eql(u8, arg, "--user-agent")) {
            config.user_agent = args.next() orelse return ParseError.MissingArgValue;
        } else if (std.mem.eql(u8, arg, "--random-agent")) {
            config.user_agent = "";
        } else if (std.mem.eql(u8, arg, "-c") or std.mem.eql(u8, arg, "--cookies")) {
            config.cookies = args.next() orelse return ParseError.MissingArgValue;
        } else if (std.mem.eql(u8, arg, "-k") or std.mem.eql(u8, arg, "--insecure")) {
            config.insecure = true;
        } else if (std.mem.eql(u8, arg, "--no-insecure")) {
            config.insecure = false;
        } else if (std.mem.eql(u8, arg, "--follow-redirects") or std.mem.eql(u8, arg, "-r-http")) {
            config.follow_redirects = true;
        } else if (std.mem.eql(u8, arg, "--timeout")) {
            const val = args.next() orelse return ParseError.MissingArgValue;
            config.timeout_ms = std.fmt.parseInt(u32, val, 10) catch return ParseError.InvalidTimeout;
        } else if (std.mem.eql(u8, arg, "--proxy")) {
            config.proxy = args.next() orelse return ParseError.MissingArgValue;

            // Scanning
        } else if (std.mem.eql(u8, arg, "-t")) {
            const val = args.next() orelse return ParseError.MissingArgValue;
            const t = std.fmt.parseInt(u16, val, 10) catch return ParseError.InvalidThreads;
            if (t == 0) return ParseError.InvalidThreads;
            config.threads = t;
        } else if (std.mem.eql(u8, arg, "-r") or std.mem.eql(u8, arg, "--recursive")) {
            config.recursive = true;
        } else if (std.mem.eql(u8, arg, "--depth")) {
            const val = args.next() orelse return ParseError.MissingArgValue;
            config.depth = std.fmt.parseInt(u16, val, 10) catch return ParseError.InvalidDepth;
        } else if (std.mem.eql(u8, arg, "--no-calibrate")) {
            config.no_calibrate = true;
        } else if (std.mem.eql(u8, arg, "--discover-backup") or std.mem.eql(u8, arg, "-db")) {
            config.discover_backup = true;
        } else if (std.mem.eql(u8, arg, "-f") or std.mem.eql(u8, arg, "--add-slash")) {
            config.add_slash = true;
        } else if (std.mem.eql(u8, arg, "--force-recursion")) {
            config.force_recursion = true;

            // Rate
        } else if (std.mem.eql(u8, arg, "--rate")) {
            const val = args.next() orelse return ParseError.MissingArgValue;
            config.rate = std.fmt.parseInt(u64, val, 10) catch return ParseError.InvalidRate;
        } else if (std.mem.eql(u8, arg, "--auto-tune")) {
            config.auto_tune = true;
        } else if (std.mem.eql(u8, arg, "--auto-bail")) {
            config.auto_bail = true;

            // Matchers
        } else if (std.mem.eql(u8, arg, "-mc")) {
            const val = args.next() orelse return ParseError.MissingArgValue;
            try parseStatusCodes(&config.match_codes, val);
        } else if (std.mem.eql(u8, arg, "-fc")) {
            const val = args.next() orelse return ParseError.MissingArgValue;
            try parseStatusCodes(&config.filter_codes, val);
        } else if (std.mem.eql(u8, arg, "-ms")) {
            const val = args.next() orelse return ParseError.MissingArgValue;
            try parseU64List(&config.match_sizes, val);
        } else if (std.mem.eql(u8, arg, "-fs")) {
            const val = args.next() orelse return ParseError.MissingArgValue;
            try parseU64List(&config.filter_sizes, val);
        } else if (std.mem.eql(u8, arg, "-mw")) {
            const val = args.next() orelse return ParseError.MissingArgValue;
            try parseU64List(&config.match_words, val);
        } else if (std.mem.eql(u8, arg, "-fw")) {
            const val = args.next() orelse return ParseError.MissingArgValue;
            try parseU64List(&config.filter_words, val);
        } else if (std.mem.eql(u8, arg, "-ml")) {
            const val = args.next() orelse return ParseError.MissingArgValue;
            try parseU64List(&config.match_lines, val);
        } else if (std.mem.eql(u8, arg, "-fl")) {
            const val = args.next() orelse return ParseError.MissingArgValue;
            try parseU64List(&config.filter_lines, val);
        } else if (std.mem.eql(u8, arg, "--filter-regex")) {
            config.filter_regex = args.next() orelse return ParseError.MissingArgValue;

            // Detection
        } else if (std.mem.eql(u8, arg, "-sC")) {
            config.extractors_enabled = true;

            // Output
        } else if (std.mem.eql(u8, arg, "-o")) {
            config.output_path = args.next() orelse return ParseError.MissingArgValue;
        } else if (std.mem.eql(u8, arg, "-of")) {
            const val = args.next() orelse return ParseError.MissingArgValue;
            config.output_format = OutputFormat.fromStr(val) orelse return ParseError.InvalidOutputFormat;
        } else if (std.mem.eql(u8, arg, "--silent")) {
            config.silent = true;
        } else if (std.mem.eql(u8, arg, "-q") or std.mem.eql(u8, arg, "--quiet")) {
            config.quiet = true;
        } else if (std.mem.eql(u8, arg, "--no-color") or std.mem.eql(u8, arg, "-nc")) {
            config.no_color = true;

            // Distributed
        } else if (std.mem.eql(u8, arg, "--shard")) {
            const val = args.next() orelse return ParseError.MissingArgValue;
            const slash = std.mem.indexOfScalar(u8, val, '/') orelse return ParseError.InvalidShard;
            config.shard_id = std.fmt.parseInt(u16, val[0..slash], 10) catch return ParseError.InvalidShard;
            config.shard_total = std.fmt.parseInt(u16, val[slash + 1 ..], 10) catch return ParseError.InvalidShard;
            if (config.shard_total == 0) return ParseError.InvalidShard;
            if (config.shard_id >= config.shard_total) return ParseError.InvalidShard;
        } else if (std.mem.eql(u8, arg, "--shuffle")) {
            config.shuffle = true;
        } else if (std.mem.eql(u8, arg, "--seed")) {
            const val = args.next() orelse return ParseError.MissingArgValue;
            config.seed = std.fmt.parseInt(u64, val, 10) catch return ParseError.InvalidSeed;

            // Resume
        } else if (std.mem.eql(u8, arg, "--resume")) {
            if (args.next()) |val| {
                if (val.len > 0 and val[0] == '-') {
                    config.resume_path = "zb-resume.json";
                } else {
                    config.resume_path = val;
                }
            } else {
                config.resume_path = "zb-resume.json";
            }

            // DNS
        } else if (std.mem.eql(u8, arg, "--resolvers")) {
            config.resolvers = args.next() orelse return ParseError.MissingArgValue;
        } else if (std.mem.eql(u8, arg, "--dns-type")) {
            config.dns_type = args.next() orelse return ParseError.MissingArgValue;

            // Unknown
        } else if (arg.len > 0 and arg[0] == '-') {
            return ParseError.UnknownFlag;
        }
    }

    if (config.resume_path.len > 0) return config;

    try validate(&config);

    return config;
}

fn validate(config: *const Config) ParseError!void {
    switch (config.mode) {
        .dir, .vhost, .fuzz => {
            if (config.url.len == 0) return ParseError.MissingTarget;
        },
        .dns => {
            if (config.domain.len == 0) return ParseError.MissingDomain;
        },
    }

    if (config.wordlist_path.len == 0) return ParseError.MissingWordlist;

    std.fs.cwd().access(config.wordlist_path, .{}) catch return ParseError.WordlistNotFound;

    if (config.match_codes.items.len > 0 and config.filter_codes.items.len > 0)
        return ParseError.ConflictingFilters;
}

fn parseStatusCodes(list: *std.ArrayList(u16), spec: []const u8) (ParseError || std.mem.Allocator.Error)!void {
    var it = std.mem.splitScalar(u8, spec, ',');
    while (it.next()) |token| {
        const trimmed = std.mem.trim(u8, token, " ");
        if (trimmed.len == 0) continue;

        if (std.mem.indexOfScalar(u8, trimmed, '-')) |dash| {
            const start = std.fmt.parseInt(u16, trimmed[0..dash], 10) catch return ParseError.InvalidStatusCode;
            const end = std.fmt.parseInt(u16, trimmed[dash + 1 ..], 10) catch return ParseError.InvalidStatusCode;
            if (start > end) return ParseError.InvalidStatusCode;
            var code = start;
            while (code <= end) : (code += 1) {
                try list.append(code);
            }
        } else {
            const code = std.fmt.parseInt(u16, trimmed, 10) catch return ParseError.InvalidStatusCode;
            try list.append(code);
        }
    }
}

fn parseU64List(list: *std.ArrayList(u64), spec: []const u8) (ParseError || std.mem.Allocator.Error)!void {
    var it = std.mem.splitScalar(u8, spec, ',');
    while (it.next()) |token| {
        const trimmed = std.mem.trim(u8, token, " ");
        if (trimmed.len == 0) continue;
        const val = std.fmt.parseInt(u64, trimmed, 10) catch return ParseError.InvalidSize;
        try list.append(val);
    }
}

fn parseCommaSeparatedStr(list: *std.ArrayList([]const u8), spec: []const u8) std.mem.Allocator.Error!void {
    var it = std.mem.splitScalar(u8, spec, ',');
    while (it.next()) |token| {
        const trimmed = std.mem.trim(u8, token, " ");
        if (trimmed.len == 0) continue;
        try list.append(trimmed);
    }
}

pub fn printBanner(writer: anytype) void {
    writer.writeAll(
        \\
        \\  ███████╗██████╗
        \\  ╚══███╔╝██╔══██╗
        \\    ███╔╝ ██████╔╝
        \\   ███╔╝  ██╔══██╗
        \\  ███████╗██████╔╝
        \\  ╚══════╝╚═════╝  v
    ) catch {};
    writer.writeAll(version) catch {};
    writer.writeAll("\n\n") catch {};
}

pub fn printUsage() void {
    const stderr = std.io.getStdErr().writer();
    printBanner(stderr);
    stderr.writeAll(
        \\Usage: zb <mode> [options]
        \\
        \\MODES:
        \\  dir                     Directory and file brute-forcing
        \\  vhost                   Virtual Host enumeration
        \\  dns                     Subdomain brute-forcing (raw UDP)
        \\  fuzz                    Generic FUZZ keyword replacement
        \\
        \\TARGET & INPUT:
        \\  -u <url>                Target URL (use FUZZ in fuzz/vhost modes)
        \\  -d <domain>             Target base domain (dns mode)
        \\  -w <file>               Wordlist file path (mmap loaded)
        \\  -x <ext1,ext2>          Extensions to append (e.g. php,html,json)
        \\
        \\HTTP OPTIONS:
        \\  -X <method>             HTTP method (default: GET)
        \\  -H <header>             Custom header (repeatable)
        \\  -d-post <data>          POST/PUT body payload
        \\  -c <cookies>            Cookies string
        \\  -a / --user-agent <ua>  Custom User-Agent
        \\  --random-agent          Rotate through built-in user-agents
        \\  -k / --insecure         Skip TLS verification (default: on)
        \\  --follow-redirects      Follow 301/302 redirects
        \\  --timeout <ms>          Request timeout (default: 5000)
        \\  --proxy <url>           HTTP/HTTPS/SOCKS5 proxy
        \\
        \\RECURSION & CALIBRATION:
        \\  -r / --recursive        Enable recursive directory scanning
        \\  --depth <n>             Max recursion depth (default: 3)
        \\  --force-recursion       Only recurse on non-filtered responses
        \\  --no-calibrate          Disable Soft-404 / Wildcard calibration
        \\  --discover-backup / -db Try backup extensions on hits
        \\  -f / --add-slash        Append / to each request
        \\
        \\FILTERS & MATCHERS:
        \\  -mc <codes>             Match status codes (default: 200,204,301,302,307,401,403)
        \\  -fc <codes>             Filter status codes
        \\  -ms / -fs <sizes>       Match / Filter response sizes
        \\  -mw / -fw <words>       Match / Filter word counts
        \\  -ml / -fl <lines>       Match / Filter line counts
        \\  --filter-regex <pat>    Filter by regex on body
        \\
        \\  Status codes support ranges: -mc 200,300-399,403
        \\
        \\DNS OPTIONS:
        \\  --resolvers <ips>       DNS resolvers (default: 1.1.1.1,8.8.8.8)
        \\  --dns-type <type>       Query type: A, AAAA, CNAME, TXT
        \\
        \\PERFORMANCE & EVASION:
        \\  -t <threads>            Worker threads (default: CPU cores)
        \\  --rate <rps>            Max requests per second
        \\  --auto-tune             Auto-adjust rate on errors
        \\  --auto-bail             Stop on excessive errors
        \\  --shuffle               Permute wordlist order (BlackRock)
        \\  --seed <n>              Seed for permutation
        \\
        \\DETECTION:
        \\  -sC                     Enable response extractors
        \\
        \\OUTPUT:
        \\  -o <file>               Output file
        \\  -of <format>            Format: normal, json, ndjson, csv
        \\  --silent                Only output matched URLs
        \\  -q / --quiet            Suppress banner and progress
        \\  --no-color / -nc        Disable colors
        \\
        \\DISTRIBUTED:
        \\  --shard <N>/<total>     Deterministic wordlist sharding
        \\  --resume <file>         Resume from checkpoint
        \\
    ) catch {};
}

pub fn printConfigSummary(config: *const Config, writer: anytype) void {
    writer.print("  Target: {s}\n", .{if (config.url.len > 0) config.url else config.domain}) catch {};
    writer.print("  Mode: {s}", .{@tagName(config.mode)}) catch {};

    if (config.extensions.items.len > 0) {
        writer.writeAll(" (extensions: ") catch {};
        for (config.extensions.items, 0..) |ext, i| {
            if (i > 0) writer.writeAll(", ") catch {};
            writer.writeAll(ext) catch {};
        }
        writer.writeAll(")") catch {};
    }
    writer.writeAll("\n") catch {};

    writer.print("  Wordlist: {s}\n", .{config.wordlist_path}) catch {};
    writer.print("  Threads: {d}\n", .{config.threads}) catch {};

    if (config.proxy.len > 0) {
        writer.print("  Proxy: {s}\n", .{config.proxy}) catch {};
    }

    if (config.rate > 0) {
        writer.print("  Rate limit: {d} rps\n", .{config.rate}) catch {};
    }

    if (config.recursive) {
        writer.print("  Recursion: depth {d}\n", .{config.depth}) catch {};
    }

    if (config.shard_total > 1) {
        writer.print("  Shard: {d}/{d}\n", .{ config.shard_id, config.shard_total }) catch {};
    }
}

pub fn formatError(err: ParseError) []const u8 {
    return switch (err) {
        ParseError.MissingMode => "missing mode: use 'zb <dir|vhost|dns|fuzz> [options]'",
        ParseError.InvalidMode => "invalid mode: expected dir, vhost, dns, or fuzz",
        ParseError.MissingTarget => "missing target: use -u <url>",
        ParseError.MissingDomain => "missing domain: use -d <domain> for dns mode",
        ParseError.MissingWordlist => "missing wordlist: use -w <file>",
        ParseError.WordlistNotFound => "wordlist file not found",
        ParseError.InvalidStatusCode => "invalid status code (use: 200,301,300-399)",
        ParseError.InvalidSize => "invalid size value",
        ParseError.InvalidCount => "invalid count value",
        ParseError.InvalidShard => "invalid shard (use: --shard N/M where N < M)",
        ParseError.InvalidThreads => "invalid thread count (must be >= 1)",
        ParseError.InvalidTimeout => "invalid timeout value",
        ParseError.InvalidRate => "invalid rate value",
        ParseError.InvalidSeed => "invalid seed value",
        ParseError.InvalidDepth => "invalid depth value",
        ParseError.InvalidOutputFormat => "invalid format: expected normal, json, ndjson, or csv",
        ParseError.UnknownFlag => "unknown flag (use 'zb --help' for usage)",
        ParseError.MissingArgValue => "missing value for flag",
        ParseError.ConflictingFilters => "-mc and -fc cannot be used together",
    };
}
