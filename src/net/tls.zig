const std = @import("std");
const net = std.net;
const posix = std.posix;
const crypto = std.crypto;
const Certificate = crypto.Certificate;
const tls = crypto.tls;
const Allocator = std.mem.Allocator;

pub const TlsStream = struct {
    client: tls.Client,
    tcp: net.Stream,

    pub fn read(self: *TlsStream, buf: []u8) !usize {
        return self.client.read(self.tcp, buf);
    }

    pub fn readAll(self: *TlsStream, buf: []u8) !usize {
        return self.client.readAll(self.tcp, buf);
    }

    pub fn write(self: *TlsStream, bytes: []const u8) !usize {
        return self.client.write(self.tcp, bytes);
    }

    pub fn writeAll(self: *TlsStream, bytes: []const u8) !void {
        return self.client.writeAll(self.tcp, bytes);
    }

    pub fn eof(self: *const TlsStream) bool {
        return self.client.eof();
    }

    pub fn close(self: *TlsStream) void {
        _ = self.client.writeEnd(self.tcp, "", true) catch 0;
        self.tcp.close();
    }
};

pub const CaBundle = struct {
    bundle: Certificate.Bundle,

    pub fn initSystem(allocator: Allocator) !CaBundle {
        var bundle: Certificate.Bundle = .{};
        try bundle.rescan(allocator);
        return .{ .bundle = bundle };
    }

    pub fn initNoVerify() CaBundle {
        return .{ .bundle = .{} };
    }

    pub fn deinit(self: *CaBundle, allocator: Allocator) void {
        self.bundle.deinit(allocator);
    }
};

pub fn connect(tcp: net.Stream, host: []const u8, ca: ?*const CaBundle) !TlsStream {
    const options: tls.Client.Options = .{
        .host = if (host.len > 0) .{ .explicit = host } else .no_verification,
        .ca = if (ca) |c|
            if (c.bundle.bytes.items.len > 0) .{ .bundle = c.bundle } else .no_verification
        else
            .no_verification,
    };
    const client = try tls.Client.init(tcp, options);
    return .{ .client = client, .tcp = tcp };
}

pub fn connectInsecure(tcp: net.Stream) !TlsStream {
    const options: tls.Client.Options = .{
        .host = .no_verification,
        .ca = .no_verification,
    };
    const client = try tls.Client.init(tcp, options);
    return .{ .client = client, .tcp = tcp };
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "TlsStream struct layout" {
    const stream = TlsStream{
        .client = undefined,
        .tcp = undefined,
    };
    try std.testing.expect(@sizeOf(@TypeOf(stream)) > 0);
}

test "CaBundle initNoVerify" {
    const ca = CaBundle.initNoVerify();
    try std.testing.expectEqual(@as(usize, 0), ca.bundle.bytes.items.len);
}

test "CaBundle initSystem" {
    const allocator = std.testing.allocator;
    var ca = CaBundle.initSystem(allocator) catch return;
    defer ca.deinit(allocator);
    try std.testing.expect(ca.bundle.bytes.items.len > 0);
}
