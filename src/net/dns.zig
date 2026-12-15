const std = @import("std");
const posix = std.posix;
const net = std.net;
const mem = std.mem;

pub const QueryType = enum(u16) {
    A = 1,
    AAAA = 28,
    CNAME = 5,
    TXT = 16,

    pub fn fromStr(s: []const u8) ?QueryType {
        if (mem.eql(u8, s, "A")) return .A;
        if (mem.eql(u8, s, "AAAA")) return .AAAA;
        if (mem.eql(u8, s, "CNAME")) return .CNAME;
        if (mem.eql(u8, s, "TXT")) return .TXT;
        return null;
    }

    pub fn name(self: QueryType) []const u8 {
        return switch (self) {
            .A => "A",
            .AAAA => "AAAA",
            .CNAME => "CNAME",
            .TXT => "TXT",
        };
    }
};

pub const ResponseCode = enum(u4) {
    no_error = 0,
    format_error = 1,
    server_failure = 2,
    nxdomain = 3,
    not_implemented = 4,
    refused = 5,
    _,
};

pub const MAX_ANSWERS = 16;
pub const MAX_DATA_LEN: u16 = 255;

pub const DnsRecord = struct {
    rtype: u16,
    ttl: u32,
    data: [MAX_DATA_LEN]u8,
    data_len: u8,

    pub fn dataSlice(self: *const DnsRecord) []const u8 {
        return self.data[0..self.data_len];
    }
};

pub const DnsResponse = struct {
    id: u16,
    rcode: ResponseCode,
    truncated: bool,
    answer_count: u16,
    answers: [MAX_ANSWERS]DnsRecord,

    pub fn isNxDomain(self: *const DnsResponse) bool {
        return self.rcode == .nxdomain;
    }

    pub fn hasAnswers(self: *const DnsResponse) bool {
        return self.answer_count > 0 and self.rcode == .no_error;
    }

    pub fn answerSlice(self: *const DnsResponse) []const DnsRecord {
        return self.answers[0..@min(self.answer_count, MAX_ANSWERS)];
    }
};

pub const DnsError = error{
    NameTooLong,
    LabelTooLong,
    BufferTooSmall,
    InvalidResponse,
    TruncatedPacket,
    CompressionLoop,
};

pub fn encodeName(buf: []u8, domain: []const u8) DnsError!usize {
    if (domain.len == 0 or domain.len > 253) return DnsError.NameTooLong;
    var pos: usize = 0;
    var rest = domain;

    while (rest.len > 0) {
        const dot = mem.indexOfScalar(u8, rest, '.') orelse rest.len;
        if (dot == 0 or dot > 63) return DnsError.LabelTooLong;
        if (pos + 1 + dot + 1 > buf.len) return DnsError.BufferTooSmall;

        buf[pos] = @intCast(dot);
        pos += 1;
        @memcpy(buf[pos..][0..dot], rest[0..dot]);
        pos += dot;

        rest = if (dot < rest.len) rest[dot + 1 ..] else &.{};
    }

    if (pos + 1 > buf.len) return DnsError.BufferTooSmall;
    buf[pos] = 0;
    pos += 1;
    return pos;
}

pub fn buildQuery(buf: []u8, id: u16, domain: []const u8, qtype: QueryType) DnsError!usize {
    if (buf.len < 12) return DnsError.BufferTooSmall;

    // Header
    writeU16(buf[0..2], id);
    writeU16(buf[2..4], 0x0100); // flags: standard query, recursion desired
    writeU16(buf[4..6], 1); // QDCOUNT
    writeU16(buf[6..8], 0); // ANCOUNT
    writeU16(buf[8..10], 0); // NSCOUNT
    writeU16(buf[10..12], 0); // ARCOUNT

    // Question section
    var pos: usize = 12;
    const name_len = try encodeName(buf[pos..], domain);
    pos += name_len;

    if (pos + 4 > buf.len) return DnsError.BufferTooSmall;
    writeU16(buf[pos..][0..2], @intFromEnum(qtype));
    pos += 2;
    writeU16(buf[pos..][0..2], 1); // QCLASS = IN
    pos += 2;

    return pos;
}

pub fn parseResponse(data: []const u8) DnsError!DnsResponse {
    if (data.len < 12) return DnsError.InvalidResponse;

    const id = readU16(data[0..2]);
    const flags = readU16(data[2..4]);
    const qr = (flags >> 15) & 1;
    if (qr != 1) return DnsError.InvalidResponse;

    const tc = (flags >> 9) & 1;
    const rcode: u4 = @intCast(flags & 0xF);
    const qdcount = readU16(data[4..6]);
    const ancount = readU16(data[6..8]);

    var resp = DnsResponse{
        .id = id,
        .rcode = @enumFromInt(rcode),
        .truncated = tc == 1,
        .answer_count = @min(ancount, MAX_ANSWERS),
        .answers = undefined,
    };

    // Skip question section
    var offset: usize = 12;
    for (0..qdcount) |_| {
        offset = try skipName(data, offset);
        if (offset + 4 > data.len) return DnsError.TruncatedPacket;
        offset += 4; // QTYPE + QCLASS
    }

    // Parse answer section
    const count = @min(ancount, MAX_ANSWERS);
    for (0..count) |i| {
        offset = try skipName(data, offset);
        if (offset + 10 > data.len) return DnsError.TruncatedPacket;

        const rtype = readU16(data[offset..][0..2]);
        offset += 2;
        offset += 2; // CLASS
        const ttl = readU32(data[offset..][0..4]);
        offset += 4;
        const rdlength = readU16(data[offset..][0..2]);
        offset += 2;

        if (offset + rdlength > data.len) return DnsError.TruncatedPacket;

        var record = DnsRecord{
            .rtype = rtype,
            .ttl = ttl,
            .data = undefined,
            .data_len = 0,
        };

        const rdata = data[offset .. offset + rdlength];
        formatRdata(data, rtype, rdata, offset, &record.data, &record.data_len);
        offset += rdlength;

        resp.answers[i] = record;
    }

    return resp;
}

fn formatRdata(packet: []const u8, rtype: u16, rdata: []const u8, rdata_offset: usize, out: *[MAX_DATA_LEN]u8, out_len: *u8) void {
    switch (rtype) {
        1 => { // A
            if (rdata.len == 4) {
                const s = std.fmt.bufPrint(out, "{d}.{d}.{d}.{d}", .{ rdata[0], rdata[1], rdata[2], rdata[3] }) catch return;
                out_len.* = @intCast(s.len);
            }
        },
        28 => { // AAAA
            if (rdata.len == 16) {
                var groups: [8]u16 = undefined;
                for (0..8) |g| {
                    groups[g] = @as(u16, rdata[g * 2]) << 8 | rdata[g * 2 + 1];
                }
                const s = std.fmt.bufPrint(out, "{x}:{x}:{x}:{x}:{x}:{x}:{x}:{x}", .{
                    groups[0], groups[1], groups[2], groups[3],
                    groups[4], groups[5], groups[6], groups[7],
                }) catch return;
                out_len.* = @intCast(s.len);
            }
        },
        5 => { // CNAME
            var name_buf: [253]u8 = undefined;
            const name_len = decodeName(packet, rdata_offset, &name_buf, 0) catch return;
            const copy_len = @min(name_len.len, MAX_DATA_LEN);
            @memcpy(out[0..copy_len], name_buf[0..copy_len]);
            out_len.* = @intCast(copy_len);
        },
        16 => { // TXT
            var pos: usize = 0;
            var wpos: usize = 0;
            while (pos < rdata.len) {
                const txt_len = rdata[pos];
                pos += 1;
                if (pos + txt_len > rdata.len) break;
                const copy_len = @min(txt_len, @as(u8, @intCast(MAX_DATA_LEN -| wpos)));
                @memcpy(out[wpos..][0..copy_len], rdata[pos..][0..copy_len]);
                wpos += copy_len;
                pos += txt_len;
            }
            out_len.* = @intCast(wpos);
        },
        else => {
            const copy_len = @min(rdata.len, MAX_DATA_LEN);
            @memcpy(out[0..copy_len], rdata[0..copy_len]);
            out_len.* = @intCast(copy_len);
        },
    }
}

const DecodeResult = struct { len: usize, next_offset: usize };

fn decodeName(packet: []const u8, start: usize, buf: []u8, depth: u8) DnsError!DecodeResult {
    if (depth > 10) return DnsError.CompressionLoop;

    var offset = start;
    var pos: usize = 0;
    var jumped = false;
    var first_jump_next: usize = 0;

    while (offset < packet.len) {
        const label_len = packet[offset];
        if (label_len == 0) {
            if (!jumped) first_jump_next = offset + 1;
            break;
        }

        if (label_len & 0xC0 == 0xC0) {
            if (offset + 1 >= packet.len) return DnsError.TruncatedPacket;
            if (!jumped) first_jump_next = offset + 2;
            jumped = true;
            const ptr_offset = (@as(usize, label_len & 0x3F) << 8) | packet[offset + 1];
            if (ptr_offset >= packet.len) return DnsError.InvalidResponse;
            offset = ptr_offset;
            continue;
        }

        offset += 1;
        if (offset + label_len > packet.len) return DnsError.TruncatedPacket;

        if (pos > 0 and pos < buf.len) {
            buf[pos] = '.';
            pos += 1;
        }
        const copy_len = @min(label_len, @as(u8, @intCast(buf.len -| pos)));
        @memcpy(buf[pos..][0..copy_len], packet[offset..][0..copy_len]);
        pos += copy_len;
        offset += label_len;
    }

    return .{
        .len = pos,
        .next_offset = if (jumped) first_jump_next else offset + 1,
    };
}

fn skipName(data: []const u8, start: usize) DnsError!usize {
    var offset = start;
    while (offset < data.len) {
        const b = data[offset];
        if (b == 0) return offset + 1;
        if (b & 0xC0 == 0xC0) return offset + 2;
        offset += 1 + b;
    }
    return DnsError.TruncatedPacket;
}

fn writeU16(buf: *[2]u8, val: u16) void {
    buf[0] = @intCast(val >> 8);
    buf[1] = @intCast(val & 0xFF);
}

fn readU16(buf: *const [2]u8) u16 {
    return @as(u16, buf[0]) << 8 | buf[1];
}

fn readU32(buf: *const [4]u8) u32 {
    return @as(u32, buf[0]) << 24 | @as(u32, buf[1]) << 16 | @as(u32, buf[2]) << 8 | buf[3];
}

pub fn sendQuery(
    sock: posix.socket_t,
    resolver: net.Address,
    domain: []const u8,
    qtype: QueryType,
    id: u16,
) !usize {
    var query_buf: [512]u8 = undefined;
    const query_len = try buildQuery(&query_buf, id, domain, qtype);
    return posix.sendto(sock, query_buf[0..query_len], 0, &resolver.any, resolver.getOsSockLen());
}

pub fn recvResponse(sock: posix.socket_t, buf: []u8) !DnsResponse {
    const n = posix.recv(sock, buf, 0) catch |err| switch (err) {
        error.WouldBlock => return error.WouldBlock,
        else => return err,
    };
    if (n < 12) return DnsError.InvalidResponse;
    return parseResponse(buf[0..n]);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "encodeName basic" {
    var buf: [256]u8 = undefined;
    const len = try encodeName(&buf, "sub.example.com");
    try std.testing.expectEqual(@as(usize, 17), len);
    try std.testing.expectEqual(@as(u8, 3), buf[0]); // "sub" length
    try std.testing.expectEqualSlices(u8, "sub", buf[1..4]);
    try std.testing.expectEqual(@as(u8, 7), buf[4]); // "example" length
    try std.testing.expectEqualSlices(u8, "example", buf[5..12]);
    try std.testing.expectEqual(@as(u8, 3), buf[12]); // "com" length
    try std.testing.expectEqualSlices(u8, "com", buf[13..16]);
    try std.testing.expectEqual(@as(u8, 0), buf[16]); // terminator
}

test "encodeName single label" {
    var buf: [256]u8 = undefined;
    const len = try encodeName(&buf, "localhost");
    try std.testing.expectEqual(@as(usize, 11), len);
    try std.testing.expectEqual(@as(u8, 9), buf[0]);
}

test "encodeName too long label" {
    var buf: [256]u8 = undefined;
    const long_label = "a" ** 64 ++ ".com";
    try std.testing.expectError(DnsError.LabelTooLong, encodeName(&buf, long_label));
}

test "buildQuery produces valid packet" {
    var buf: [512]u8 = undefined;
    const len = try buildQuery(&buf, 0x1234, "example.com", .A);

    try std.testing.expectEqual(@as(u16, 0x1234), readU16(buf[0..2]));
    try std.testing.expectEqual(@as(u16, 0x0100), readU16(buf[2..4])); // flags
    try std.testing.expectEqual(@as(u16, 1), readU16(buf[4..6])); // QDCOUNT
    try std.testing.expectEqual(@as(u16, 0), readU16(buf[6..8])); // ANCOUNT

    // QNAME starts at offset 12
    try std.testing.expectEqual(@as(u8, 7), buf[12]); // "example"
    // QTYPE at end
    const qtype_off = len - 4;
    try std.testing.expectEqual(@as(u16, 1), readU16(buf[qtype_off..][0..2])); // A
    try std.testing.expectEqual(@as(u16, 1), readU16(buf[qtype_off + 2 ..][0..2])); // IN
}

test "parseResponse A record" {
    // Hand-crafted DNS response for example.com -> 93.184.216.34
    var pkt: [64]u8 = undefined;
    // Header
    writeU16(pkt[0..2], 0x1234); // ID
    writeU16(pkt[2..4], 0x8180); // flags: response, recursion desired + available
    writeU16(pkt[4..6], 1); // QDCOUNT
    writeU16(pkt[6..8], 1); // ANCOUNT
    writeU16(pkt[8..10], 0);
    writeU16(pkt[10..12], 0);

    // Question: example.com A IN
    var pos: usize = 12;
    const qname_len = try encodeName(pkt[pos..], "example.com");
    pos += qname_len;
    writeU16(pkt[pos..][0..2], 1); // A
    pos += 2;
    writeU16(pkt[pos..][0..2], 1); // IN
    pos += 2;

    // Answer: pointer to qname, A, IN, TTL=300, 4 bytes
    pkt[pos] = 0xC0;
    pkt[pos + 1] = 12; // pointer to offset 12 (qname)
    pos += 2;
    writeU16(pkt[pos..][0..2], 1); // TYPE A
    pos += 2;
    writeU16(pkt[pos..][0..2], 1); // CLASS IN
    pos += 2;
    pkt[pos] = 0;
    pkt[pos + 1] = 0;
    pkt[pos + 2] = 1;
    pkt[pos + 3] = 44; // TTL = 300
    pos += 4;
    writeU16(pkt[pos..][0..2], 4); // RDLENGTH
    pos += 2;
    pkt[pos] = 93;
    pkt[pos + 1] = 184;
    pkt[pos + 2] = 216;
    pkt[pos + 3] = 34;
    pos += 4;

    const resp = try parseResponse(pkt[0..pos]);
    try std.testing.expectEqual(@as(u16, 0x1234), resp.id);
    try std.testing.expect(resp.rcode == .no_error);
    try std.testing.expect(!resp.truncated);
    try std.testing.expectEqual(@as(u16, 1), resp.answer_count);
    try std.testing.expectEqualSlices(u8, "93.184.216.34", resp.answers[0].dataSlice());
}

test "parseResponse NXDOMAIN" {
    var pkt: [32]u8 = undefined;
    writeU16(pkt[0..2], 0xABCD);
    writeU16(pkt[2..4], 0x8183); // response + NXDOMAIN (rcode 3)
    writeU16(pkt[4..6], 1);
    writeU16(pkt[6..8], 0); // no answers
    writeU16(pkt[8..10], 0);
    writeU16(pkt[10..12], 0);
    // Question
    var pos: usize = 12;
    const qlen = try encodeName(pkt[pos..], "nx.com");
    pos += qlen;
    writeU16(pkt[pos..][0..2], 1);
    pos += 2;
    writeU16(pkt[pos..][0..2], 1);
    pos += 2;

    const resp = try parseResponse(pkt[0..pos]);
    try std.testing.expect(resp.isNxDomain());
    try std.testing.expect(!resp.hasAnswers());
}

test "parseResponse too short" {
    const short = [_]u8{ 0, 0, 0, 0, 0 };
    try std.testing.expectError(DnsError.InvalidResponse, parseResponse(&short));
}

test "QueryType fromStr" {
    try std.testing.expect(QueryType.fromStr("A") == .A);
    try std.testing.expect(QueryType.fromStr("AAAA") == .AAAA);
    try std.testing.expect(QueryType.fromStr("CNAME") == .CNAME);
    try std.testing.expect(QueryType.fromStr("TXT") == .TXT);
    try std.testing.expect(QueryType.fromStr("MX") == null);
}

test "QueryType name roundtrip" {
    try std.testing.expectEqualSlices(u8, "A", QueryType.A.name());
    try std.testing.expectEqualSlices(u8, "AAAA", QueryType.AAAA.name());
}

test "skipName handles pointer" {
    var data: [16]u8 = undefined;
    data[0] = 0xC0;
    data[1] = 0x0C; // pointer to offset 12
    const next = try skipName(&data, 0);
    try std.testing.expectEqual(@as(usize, 2), next);
}

test "skipName handles labels" {
    var data: [16]u8 = undefined;
    data[0] = 3;
    @memcpy(data[1..4], "foo");
    data[4] = 0; // terminator
    const next = try skipName(&data, 0);
    try std.testing.expectEqual(@as(usize, 5), next);
}
