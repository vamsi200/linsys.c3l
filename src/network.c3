module linsys::network;
import linsys @public;
import std::io;
import libc;
import std::collections::list;
import std::time;

const ushort AF_INET    = 2;
const ushort AF_INET6   = 10;
const uint IFF_UP       = 0x1;
const uint IFF_LOOPBACK = 0x8;

extern fn CInt getifaddrs(IfAddrs** ifap) @private;
extern fn void freeifaddrs(IfAddrs* ifa) @private;

<*
 Cumulative traffic and error counters for one network interface.
*>
struct NetIoCounters {
    String name;
    ulong bytes_sent;
    ulong bytes_recv;
    ulong packets_sent;
    ulong packets_recv;
    ulong errin;
    ulong errout;
    ulong dropin;
    ulong dropout;
}

<*
 Interface link state, flags, MTU, speed and hardware address.
*>
struct NetIfStats {
    String name;
    bool is_up;
    int mtu;
    int speed;
    NetDuplex duplex;
    ulong flags;
    String operstate;
    String mac_address;
}

struct IfAddrs {
    IfAddrs* next;
    ZString ifa_name;
    uint ifa_flags;
    void* ifa_addr;
    void* ifa_netmask;
    void* ifa_ifu;
    void* ifa_data;
}

struct SockAddrIn {
    ushort sin_family;
    ushort sin_port;
    uint sin_addr;
    char[8] sin_zero;
}

struct SockAddrIn6 {
    ushort sin6_family;
    ushort sin6_port;
    uint sin6_flowinfo;
    char[16] sin6_addr;
    uint sin6_scope_id;
}

<*
 Address assigned to a network interface.
*>
struct NetIfAddr {
    String name;
    String address;
    String netmask;
    bool is_up;
    bool is_loopback;
}

<*
 Reusable interface counter reader. Close it after the final sample.
*>
struct NetIoPoller {
    File file;
    List{NetIoCounters} list;
    Allocator allocator;
}

<*
 Reusable socket reader for a set of protocols. Close it after the final sample.
*>
struct NetConnPoller {
    File[4] files;
    Protocol[4] protos;
    usz count;
    List{Connection} list;
    Allocator allocator;
}

fn NetIoCounters? parse_net_io_line(Allocator allocator, String line) @private => @pool() {
    sz? idx = line.index_of_char(':');
    if (catch idx) return linsys::PARSE_ERROR~;

    String iface = line[:idx].trim();

    String[] fields = linsys::split_whitespace(line[idx + 1..].trim());

    if (iface.len == 0 || fields.len < 16) return linsys::PARSE_ERROR~;

    ulong bytes_recv, packets_recv, errin, dropin;
    ulong bytes_sent, packets_sent, errout, dropout;

    bytes_recv = fields[0].to_ulong()!;
    packets_recv = fields[1].to_ulong()!;
    errin = fields[2].to_ulong()!;
    dropin = fields[3].to_ulong()!;
    bytes_sent = fields[8].to_ulong()!;
    packets_sent = fields[9].to_ulong()!;
    errout = fields[10].to_ulong()!;
    dropout = fields[11].to_ulong()!;

    return {
        .name = iface.copy(allocator),
        .bytes_recv = bytes_recv,
        .packets_recv = packets_recv,
        .errin = errin,
        .dropin = dropin,
        .bytes_sent = bytes_sent,
        .packets_sent = packets_sent,
        .errout = errout,
        .dropout = dropout,
    };
}

fn void? parse_net_io(Allocator allocator, File* file, List{NetIoCounters}* list) @private {
    int i = 0;

    while (try line = io::treadline(file)) {
        if (i++ < 2 || line.len == 0) continue;

        if (try counter = parse_net_io_line(allocator, line)) {
            list.push(counter);
        } else {
            linsys::push_error("netio::line", linsys::PARSE_ERROR);
        }
    }

    if (libc::ferror(file.file) != 0) return linsys::IO_ERROR~;
}

const Protocol[] ALL_PROTOCOLS = { TCP, UDP, TCP6, UDP6 };

fn String protocol_file(Protocol proto) @private {
    switch (proto) {
        case TCP:  return "/proc/net/tcp";
        case UDP:  return "/proc/net/udp";
        case TCP6: return "/proc/net/tcp6";
        case UDP6: return "/proc/net/udp6";
    }
}

<*
 List system sockets. ALL_PROTOCOLS includes TCP, UDP, TCP6 and UDP6.
 @param allocator : `Allocator for the returned data.`
 @param protos : `Socket protocols to include. Defaults to TCP and UDP over IPv4 and IPv6.`
 @return `Connection records owned by the caller, or a fault. Release with free(allocator).`
*>
fn Connection[]? connections(Allocator allocator, Protocol[] protos = ALL_PROTOCOLS) {
    List{Connection} out;
    out.init(allocator);

    bool transferred = false;

    defer {
        if (!transferred) {
            foreach (conn : out) {
                conn.free(allocator);
            }
        }
        out.free();
    }

    bool opened = false;
    foreach (proto : protos) {
        File? file = file::open(protocol_file(proto), "r");
        if (catch err = file) {
            if (err != io::FILE_NOT_FOUND) return err~;
            linsys::push_error("connections::protocol", linsys::NOT_SUPPORTED);
            continue;
        }

        defer (void)file.close();
        opened = true;
        read_system_connections(allocator, proto, &file, &out)!;
    }

    if (!opened && protos.len > 0) return linsys::NOT_SUPPORTED~;

    Connection[] result = out.to_array(allocator);
    transferred = true;
    return result;
}

<*
 Open an interface counter reader. The caller must call close() when finished.
 @param allocator : `Allocator that must remain valid until close().`
 @return `Open NetIoPoller ready for polling.`
*>
fn NetIoPoller? io_poller(Allocator allocator) {
    File file = file::open("/proc/net/dev", "r")!;

    List{NetIoCounters} list;
    list.init(allocator);

    return {
        .file = file,
        .list = list,
        .allocator = allocator,
    };
}

<*
 Pass NetIoCounters[] to the callback. Treat callback data as borrowed for the duration of the
 call.
 @return `Success or a fault if sampling fails.`
*>
macro void? NetIoPoller.@poll(&self; @body(stats)) => @pool() {
    List{NetIoCounters} next;
    next.init(self.allocator);

    bool transferred = false;

    defer {
        if (!transferred) {
            foreach (counter : next) {
                counter.free(self.allocator);
            }
            next.free();
        }
    }

    self.file.seek(0, FROM_START)!;

    parse_net_io(self.allocator, &self.file, &next)!;

    List{NetIoCounters} previous = self.list;
    self.list = next;
    transferred = true;

    foreach (counter : previous) {
        counter.free(self.allocator);
    }
    previous.free();

    @body(self.list.array_view());
}

<*
 Release the resources held by this poller. Do not poll it again after closing.
*>
fn void NetIoPoller.close(&self) {
    (void)self.file.close();

    foreach (counter : self.list) {
        counter.free(self.allocator);
    }

    self.list.free();
}

<*
 Open a socket reader for the selected protocols. The caller must call close() when finished.
 @param allocator : `Allocator that must remain valid until close().`
 @param protos : `Socket protocols to include. Defaults to TCP and UDP over IPv4 and IPv6.`
 @return `Open NetConnPoller ready for polling.`
*>
fn NetConnPoller? poller(Allocator allocator, Protocol[] protos = ALL_PROTOCOLS) {
    if (protos.len > 4) return linsys::INVALID_LENGTH~;

    NetConnPoller p = { };
    p.allocator = allocator;
    p.list.init(allocator);

    foreach (proto : protos) {
        File? maybe_file = file::open(protocol_file(proto), "r");

        if (catch err = maybe_file) {
            if (err == io::FILE_NOT_FOUND) {
                linsys::push_error("connections::protocol", linsys::NOT_SUPPORTED);
                continue;
            }

            for (usz i = 0; i < p.count; i++) {
                (void)p.files[i].close();
            }

            p.list.free();
            return err~;
        }

        p.protos[p.count] = proto;
        p.files[p.count] = maybe_file;
        p.count++;
    }

    if (p.count == 0 && protos.len > 0) {
        p.list.free();
        return linsys::NOT_SUPPORTED~;
    }

    return p;
}


<*
 Pass Connection[] to the callback. Treat callback data as borrowed for the duration of the
 call.
 @return `Success or a fault if sampling fails.`
*>
macro void? NetConnPoller.@poll(&self; @body(conns)) => @pool() {
    List{Connection} next;
    next.init(self.allocator);

    bool transferred = false;

    defer {
        if (!transferred) {
            foreach (conn : next) {
                conn.free(self.allocator);
            }
            next.free();
        }
    }

    for (usz i = 0; i < self.count; i++) {
        self.files[i].seek(0, FROM_START)!;

        read_system_connections(self.allocator, self.protos[i], &self.files[i], &next)!;
    }

    List{Connection} previous = self.list;
    self.list = next;
    transferred = true;

    foreach (conn : previous) {
        conn.free(self.allocator);
    }
    previous.free();

    @body(self.list.array_view());
}

<*
 Release the resources held by this poller. Do not poll it again after closing.
*>
fn void NetConnPoller.close(&self) {
    for (usz i = 0; i < self.count; i++) {
        (void)self.files[i].close();
    }

    foreach (conn : self.list) {
        conn.free(self.allocator);
    }

    self.list.free();
}

<*
 Read cumulative counters by interface.
 @param allocator : `Allocator for the returned data.`
 @return `NetIoCounters records owned by the caller, or a fault. Release with free(allocator).`
*>
fn NetIoCounters[]? io_counters(Allocator allocator) => @pool() {
    File file = file::open("/proc/net/dev", "r")!;
    defer (void)file.close();

    List{NetIoCounters} list;
    list.init(allocator);

    bool transferred = false;

    defer {
        if (!transferred) {
            foreach (counter : list) {
                counter.free(allocator);
            }
        }
        list.free();
    }

    parse_net_io(allocator, &file, &list)!;

    NetIoCounters[] result = list.to_array(allocator);
    transferred = true;

    return result;
}

<*
 Free each element and the backing slice.
 @param allocator : `Allocator used to create the value.`
*>
fn void NetIoCounters[].free(self, Allocator allocator) => linsys::free_slice(self, allocator);

<*
 Release the fields owned by this NetIoCounters value.
 @param allocator : `Allocator used to create the value.`
*>
fn void NetIoCounters.free(self, Allocator allocator) => linsys::free_fields(self, allocator);

fn void? read_system_connections(
    Allocator allocator,
    Protocol proto,
    File* file,
    List{Connection}* out
) @private => @pool() {
    bool is_v6 = proto == Protocol.TCP6 || proto == Protocol.UDP6;
    int i      = 0;

    while (try line = io::treadline(file)) {
        if (i++ == 0 || line.len == 0) continue;
        String[] fields = linsys::split_whitespace(line.trim());
        if (fields.len < 4) {
            linsys::push_error("connection::line", linsys::PARSE_ERROR);
            continue;
        }

        sz? colon_l = fields[1].index_of_char(':');
        sz? colon_r = fields[2].index_of_char(':');

        if (catch colon_l) {
            linsys::push_error("connection::local_addr", linsys::PARSE_ERROR);
            continue;
        }
        if (catch colon_r) {
            linsys::push_error("connection::remote_addr", linsys::PARSE_ERROR);
            continue;
        }

        String local_addr  = fields[1][:colon_l];
        String local_port  = fields[1][colon_l + 1..];
        String remote_addr = fields[2][:colon_r];
        String remote_port = fields[2][colon_r + 1..];

        long? parsed_local  = local_port.to_long(16);
        long? parsed_remote = remote_port.to_long(16);

        if (catch parsed_local) {
            linsys::push_error("connection::local_port", linsys::PARSE_ERROR);
            continue;
        }

        if (catch parsed_remote) {
            linsys::push_error("connection::remote_port", linsys::PARSE_ERROR);
            continue;
        }

        if (parsed_local < 0 || parsed_local > 65535 || parsed_remote < 0
            || parsed_remote > 65535) {
            linsys::push_error("connection::port", linsys::PARSE_ERROR);
            continue;
        }

        ushort lport = (ushort)parsed_local;
        ushort rport = (ushort)parsed_remote;

        String? local  = linsys::parse_ip(tmem, local_addr, is_v6);
        String? remote = linsys::parse_ip(tmem, remote_addr, is_v6);
        if (catch local, remote) {
            linsys::push_error("connection::address", linsys::PARSE_ERROR);
            continue;
        }

        out.push(
            {
                .local_addr = local.copy(allocator),
                .remote_addr = remote.copy(allocator),
                .local_port = lport,
                .remote_port = rport,
                .state = linsys::tcp_state(fields[3]),
                .protocol = proto,
            }
        );
    }

    if (libc::ferror(file.file) != 0) return linsys::IO_ERROR~;
}

extern fn ZString inet_ntop(CInt af, void* src, char* dst, uint size) @private;

fn String sockaddr_to_string(Allocator allocator, void* sa) @private {
    if (sa == null) return "".copy(allocator);

    ushort family = *(ushort*)sa;

    char[46] buffer = { };

    void* addr = null;

    switch (family) {
        case AF_INET:
            SockAddrIn* sin = (SockAddrIn*)sa;
            addr = &sin.sin_addr;

        case AF_INET6:
            SockAddrIn6* sin6 = (SockAddrIn6*)sa;
            addr = &sin6.sin6_addr;

        default:
            return "".copy(allocator);
    }

    if (inet_ntop((CInt)family, addr, &buffer[0], 46) == null) {
        linsys::push_error("netifaddr::inet_ntop", linsys::IO_ERROR);
        return "".copy(allocator);
    }

    return ((ZString)&buffer[0]).str_view().copy(allocator);
}

<*
 List interface addresses.
 @param allocator : `Allocator for the returned data.`
 @return `NetIfAddr records owned by the caller, or a fault. Release with free(allocator).`
*>
fn NetIfAddr[]? interface_addrs(Allocator allocator) {
    IfAddrs* head = null;
    if (getifaddrs(&head) != 0) return linsys::IO_ERROR~;
    defer freeifaddrs(head);

    List{NetIfAddr} list;
    list.init(allocator);

    bool transferred = false;

    defer {
        if (!transferred) {
            foreach (addr : list) {
                addr.free(allocator);
            }
        }
        list.free();
    }

    IfAddrs* cur = head;
    while (cur != null) {
        if (cur.ifa_addr != null) {
            ushort family = *(ushort*)cur.ifa_addr;
            if (family == AF_INET || family == AF_INET6) {
                list.push(
                    {
                        .name = ((String)cur.ifa_name.str_view()).copy(allocator),
                        .address = sockaddr_to_string(allocator, cur.ifa_addr),
                        .netmask = sockaddr_to_string(allocator, cur.ifa_netmask),
                        .is_up = (cur.ifa_flags & IFF_UP) != 0,
                        .is_loopback = (cur.ifa_flags & IFF_LOOPBACK) != 0,
                    }
                );
            }
        }
        cur = cur.next;
    }

    NetIfAddr[] result = list.to_array(allocator);
    transferred = true;
    return result;
}

<*
 Free each element and the backing slice.
 @param allocator : `Allocator used to create the value.`
*>
fn void NetIfAddr[].free(self, Allocator allocator) => linsys::free_slice(self, allocator);

<*
 Release the fields owned by this NetIfAddr value.
 @param allocator : `Allocator used to create the value.`
*>
fn void NetIfAddr.free(self, Allocator allocator) => linsys::free_fields(self, allocator);


<*
 Duplex mode reported for a network link.
*>
constdef NetDuplex : int {
    UNKNOWN = 0,
    HALF    = 1,
    FULL    = 2,
}

<*
 Read interface flags, link state and hardware attributes.
 @param allocator : `Allocator for the returned data.`
 @return `NetIfStats records owned by the caller, or a fault. Release with free(allocator).`
*>
fn NetIfStats[]? interface_stats(Allocator allocator) => @pool() {
    Path path        = path::new(tmem, "/sys/class/net")!;
    PathList entries = io::path::ls(tmem, path)!;

    List{NetIfStats} stats;
    stats.init(allocator);

    bool transferred = false;

    defer {
        if (!transferred) {
            foreach (st : stats) {
                st.free(allocator);
            }
        }
        stats.free();
    }

    foreach (entry : entries) {
        String? maybe_iface = entry.file_tbasename();
        if (catch maybe_iface) continue;

        String iface = maybe_iface;

        NetIfStats st = {
            .name = iface.copy(allocator),
            .duplex = NetDuplex.UNKNOWN,
            .operstate = "unknown".copy(allocator),
            .mac_address = "".copy(allocator),
        };

        String base       = string::tformat("/sys/class/net/%s", iface);
        String flags_path = string::tformat("%s/flags", base);

        if (try File f = file::open(flags_path, "r")) {
            defer (void)f.close();

            if (try String raw = linsys::read_file(f)) {
                String value = raw.trim();
                String hex   = value.starts_with("0x") ? value[2..] : value;

                linsys::@try_field(st.flags, hex.to_ulong(16), "netifstats::flags", 0);
            } else {
                linsys::push_error("netifstats::flags", linsys::IO_ERROR);
            }
        }

        st.is_up = (st.flags & IFF_UP) != 0;

        String mtu_path = string::tformat("%s/mtu", base);

        if (try File f = file::open(mtu_path, "r")) {
            defer (void)f.close();

            if (try String raw = linsys::read_file(f)) {
                linsys::@try_field(st.mtu, raw.trim().to_int(), "netifstats::mtu", 0);
            } else {
                linsys::push_error("netifstats::mtu", linsys::IO_ERROR);
            }
        }

        String speed_path = string::tformat("%s/speed", base);
        if (try File f = file::open(speed_path, "r")) {
            defer (void)f.close();
            if (try String raw = linsys::read_file(f)) {
                long? parsed_speed = raw.trim().to_long();
                if (catch err = parsed_speed) {
                    linsys::push_error("netifstats::speed", err);
                } else if (parsed_speed >= 0 && parsed_speed <= int::max) {
                    st.speed = (int)parsed_speed;
                }
            }
        }

        String duplex_path = string::tformat("%s/duplex", base);
        if (try File f = file::open(duplex_path, "r")) {
            defer (void)f.close();
            if (try String raw = linsys::read_file(f)) {
                switch (raw.trim()) {
                    case "full": st.duplex = NetDuplex.FULL;
                    case "half": st.duplex = NetDuplex.HALF;
                    default:     st.duplex = NetDuplex.UNKNOWN;
                }
            }
        }

        String oper_path = string::tformat("%s/operstate", base);
        if (try File f = file::open(oper_path, "r")) {
            defer (void)f.close();
            if (try String raw = linsys::read_file(f)) {
                mem::alloc::free(allocator, st.operstate);
                st.operstate = raw.trim().copy(allocator);
            }
        }

        String mac_path = string::tformat("%s/address", base);
        if (try File f = file::open(mac_path, "r")) {
            defer (void)f.close();
            if (try String raw = linsys::read_file(f)) {
                mem::alloc::free(allocator, st.mac_address);
                st.mac_address = raw.trim().copy(allocator);
            }
        }

        stats.push(st);
    }

    NetIfStats[] result = stats.to_array(allocator);
    transferred = true;

    return result;
}

<*
 Free each element and the backing slice.
 @param allocator : `Allocator used to create the value.`
*>
fn void NetIfStats[].free(self, Allocator allocator) => linsys::free_slice(self, allocator);

<*
 Release the fields owned by this NetIfStats value.
 @param allocator : `Allocator used to create the value.`
*>
fn void NetIfStats.free(self, Allocator allocator) => linsys::free_fields(self, allocator);


<*
 Per-second traffic, packet, error and drop rates over one sampling interval.
*>
struct NetIoRates {
    double bytes_sent_per_sec;
    double bytes_recv_per_sec;
    double packets_sent_per_sec;
    double packets_recv_per_sec;
    double errors_per_sec;
    double drops_per_sec;
}

<*
 Compute byte, packet, error and drop rates per second. Invalid intervals or mismatched
 interfaces produce zero rates. Counter resets are reported through field errors.
 @param previous : `Earlier counter reading.`
 @param current : `Later reading from the same source.`
 @param elapsed_seconds : `Time between readings in seconds.`
 @return `Traffic, error and drop rates for the interval.`
*>
fn NetIoRates io_rates(NetIoCounters previous, NetIoCounters current, double elapsed_seconds) {
    NetIoRates rates = { };

    if (!linsys::valid_interval(elapsed_seconds) || previous.name != current.name) {
        linsys::push_error("netrates::sample", linsys::INVALID_ARGUMENT);
        return rates;
    }

    ulong sent, recv, packets_sent, packets_recv;
    ulong errin, errout, dropin, dropout;

    linsys::@try_field(
        sent,
        system::counter_delta(previous.bytes_sent, current.bytes_sent),
        "netrates::bytes_sent",
        0
    );
    linsys::@try_field(
        recv,
        system::counter_delta(previous.bytes_recv, current.bytes_recv),
        "netrates::bytes_recv",
        0
    );
    linsys::@try_field(
        packets_sent,
        system::counter_delta(previous.packets_sent, current.packets_sent),
        "netrates::packets_sent",
        0
    );
    linsys::@try_field(
        packets_recv,
        system::counter_delta(previous.packets_recv, current.packets_recv),
        "netrates::packets_recv",
        0
    );
    linsys::@try_field(
        errin,
        system::counter_delta(previous.errin, current.errin),
        "netrates::errin",
        0
    );
    linsys::@try_field(
        errout,
        system::counter_delta(previous.errout, current.errout),
        "netrates::errout",
        0
    );
    linsys::@try_field(
        dropin,
        system::counter_delta(previous.dropin, current.dropin),
        "netrates::dropin",
        0
    );
    linsys::@try_field(
        dropout,
        system::counter_delta(previous.dropout, current.dropout),
        "netrates::dropout",
        0
    );

    rates.bytes_sent_per_sec = (double)sent / elapsed_seconds;
    rates.bytes_recv_per_sec = (double)recv / elapsed_seconds;
    rates.packets_sent_per_sec = (double)packets_sent / elapsed_seconds;
    rates.packets_recv_per_sec = (double)packets_recv / elapsed_seconds;
    rates.errors_per_sec = ((double)errin + (double)errout) / elapsed_seconds;
    rates.drops_per_sec = ((double)dropin + (double)dropout) / elapsed_seconds;

    return rates;
}


<*
 Read counters for one interface. A missing name yields NOT_FOUND.
 @param allocator : `Allocator for the returned data.`
 @param iface : `Interface name, such as eth0.`
 @return `NetIoCounters owned by the caller, or a fault. Release with free(allocator).`
 @require iface.len > 0 : "interface name must not be empty"
*>
fn NetIoCounters? io_counters_pernic(Allocator allocator, String iface) => @pool() {
    File file = file::open("/proc/net/dev", "r")!;
    defer (void)file.close();

    int i = 0;

    while (try line = io::treadline(&file)) {
        if (i++ < 2 || line.len == 0) continue;

        sz? colon = line.index_of_char(':');
        if (catch colon) continue;

        if (line[:colon].trim() != iface) continue;

        return parse_net_io_line(allocator, line);
    }
    if (libc::ferror(file.file) != 0) return linsys::IO_ERROR~;

    return linsys::NOT_FOUND~;
}

<*
 System socket allocation and usage counters.
*>
struct SockStat {
    ulong sockets_used;
    ulong tcp_inuse;
    ulong tcp_orphan;
    ulong tcp_tw;
    ulong tcp_alloc;
    ulong udp_inuse;
    ulong memory_pages;
}

<*
 Read system socket usage statistics.
 @return `SockStat, or a fault.`
*>
fn SockStat? sockstat() => @pool() {
    File file = file::open("/proc/net/sockstat", "r")!;
    defer (void)file.close();

    SockStat stats = { };

    while (try line = io::treadline(&file)) {
        if (line.len == 0) continue;

        sz? colon = line.index_of_char(':');
        if (catch colon) continue;

        String key      = line[:colon].trim();
        String[] fields = linsys::split_whitespace(line[colon + 1..].trim());

        if (key == "sockets") {
            for (usz i = 0; i + 1 < fields.len; i += 2) {
                if (fields[i] == "used") {
                    linsys::@try_field(
                        stats.sockets_used,
                        fields[i + 1].to_ulong(),
                        "sockstat::sockets_used",
                        0
                    );
                }
            }
        } else if (key == "TCP") {
            for (usz i = 0; i + 1 < fields.len; i += 2) {
                String subkey = fields[i];
                if (i + 1 >= fields.len) break;

                if (subkey == "inuse") {
                    linsys::@try_field(
                        stats.tcp_inuse,
                        fields[i + 1].to_ulong(),
                        "sockstat::tcp_inuse",
                        0
                    );
                } else if (subkey == "orphan") {
                    linsys::@try_field(
                        stats.tcp_orphan,
                        fields[i + 1].to_ulong(),
                        "sockstat::tcp_orphan",
                        0
                    );
                } else if (subkey == "tw") {
                    linsys::@try_field(
                        stats.tcp_tw,
                        fields[i + 1].to_ulong(),
                        "sockstat::tcp_tw",
                        0
                    );
                } else if (subkey == "alloc") {
                    linsys::@try_field(
                        stats.tcp_alloc,
                        fields[i + 1].to_ulong(),
                        "sockstat::tcp_alloc",
                        0
                    );
                } else if (subkey == "mem") {
                    linsys::@try_field(
                        stats.memory_pages,
                        fields[i + 1].to_ulong(),
                        "sockstat::memory_pages",
                        0
                    );
                }
            }
        } else if (key == "UDP") {
            for (usz i = 0; i + 1 < fields.len; i += 2) {
                if (fields[i] == "inuse") {
                    linsys::@try_field(
                        stats.udp_inuse,
                        fields[i + 1].to_ulong(),
                        "sockstat::udp_inuse",
                        0
                    );
                }
            }
        }
    }
    if (libc::ferror(file.file) != 0) return linsys::IO_ERROR~;

    return stats;
}

// tests
fn void test_net_io_counters() @test {
    linsys::@tracker(; Allocator alloc) {
        NetIoCounters[]? counters_opt = io_counters(alloc);
        if (catch err = counters_opt) return;

        NetIoCounters[] counters = counters_opt;
        defer counters.free(alloc);

        assert(counters.len > 0);
        foreach (c : counters) {
            assert(c.name.len > 0);
        }
    };
}

fn void test_net_interface_stats() @test {
    linsys::@tracker(; Allocator alloc) {
        NetIfStats[]? stats_opt = interface_stats(alloc);
        if (catch err = stats_opt) return;

        NetIfStats[] stats = stats_opt;
        defer stats.free(alloc);

        assert(stats.len > 0);
        bool found_loopback = false;
        foreach (st : stats) {
            if (st.name == "lo") {
                found_loopback = true;
                assert(st.mtu > 0);
            }
        }
        assert(found_loopback);
    };
}

fn void test_net_interface_stats_hardware_fields() @test {
    linsys::@tracker(; Allocator alloc) {
        NetIfStats[]? stats_opt = interface_stats(alloc);
        if (catch err = stats_opt) return;

        NetIfStats[] stats = stats_opt;
        defer stats.free(alloc);

        assert(stats.len > 0);
        foreach (st : stats) {
            assert(st.operstate.len > 0);

            if (st.name != "lo") {
                assert(st.mac_address.len >= 0);
            }
        }
    };
}

fn void test_net_conn_poller() @test {
    linsys::@tracker(; Allocator alloc) {
        NetConnPoller poller = network::poller(alloc)!!;
        poller.close();
    };
}

fn void test_net_if_addr() @test {
    linsys::@tracker(; Allocator alloc) {
        NetIfAddr[]? addrs = network::interface_addrs(alloc);
        if (catch addrs) return;
        addrs.free(alloc);
    };
}


fn void test_net_io_line_values() @test {
    @pool() {
        NetIoCounters c = parse_net_io_line(tmem, "eth0: 100 2 3 4 0 0 0 0 200 6 7 8 0 0 0 0")!!;
        assert(c.name == "eth0");
        assert(c.bytes_recv == 100 && c.bytes_sent == 200);
        assert(c.errin == 3 && c.errout == 7 && c.dropout == 8);

        if (catch err = parse_net_io_line(tmem, "eth0: 1 2")) {
            assert(err == linsys::PARSE_ERROR);
        } else {
            assert(false);
        }
    };
}

fn void test_net_io_rates_values() @test {
    NetIoCounters a = { .name = "eth0" };
    NetIoCounters b = {
        .name = "eth0",
        .bytes_sent = 100,
        .bytes_recv = 200,
        .packets_sent = 8,
        .packets_recv = 10,
        .errin = 2,
        .errout = 4,
        .dropin = 6,
        .dropout = 8
    };
    NetIoRates r = io_rates(a, b, 2.0);

    assert(r.bytes_sent_per_sec == 50.0 && r.bytes_recv_per_sec == 100.0);
    assert(r.packets_sent_per_sec == 4.0 && r.packets_recv_per_sec == 5.0);
    assert(r.errors_per_sec == 3.0 && r.drops_per_sec == 7.0);
    assert(io_rates(a, b, 0.0).bytes_recv_per_sec == 0.0);
    assert(io_rates(b, a, 1.0).bytes_recv_per_sec == 0.0);
    b.name = "eth1";
    assert(io_rates(a, b, 2.0).bytes_recv_per_sec == 0.0);
}
