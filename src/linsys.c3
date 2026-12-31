import std::os;
import std::io::file;
import std::collections::list;
import libc;
import std::math;

faultdef
    NO_SUCH_PROCESS,
    PERMISSION_DENIED,
    PARSE_ERROR,
    NOT_SUPPORTED,
    PROCESS_EXITED,
    IO_ERROR,
    SCHED_NO_SUCH_PROCESS,
    SCHED_PERMISSION_DENIED,
    SCHED_INVALID,
    NICE_PERMISSION_DENIED,
    NICE_NO_SUCH_PROCESS,
    NICE_INVALID,
    UNKNOWN,
    NOT_FOUND,
    PATH_NOT_FOUND,
    NO_TERMINAL,
    TERMINAL_NOT_FOUND,
    READ_LINK_ERROR,
    INVALID_ARGUMENT,
    USER_NOT_FOUND,
    ACCESS_DENIED,
    INVALID_LENGTH,
    COUNTER_RESET;

macro void free_slice(slice, Allocator allocator) @private {
    $assert $defined(slice[0].free(allocator)) : "element type must have .free(Allocator)";
    foreach (item : slice) item.free(allocator);
    mem::alloc::free(allocator, slice);
}

macro void free_fields(self, Allocator allocator) @private {
    $foreach $field : $Typeof(self)::members:
        $if $field.type.name == "String":
            mem::alloc::free(allocator, self.$eval($field.name));
        $endif
    $endforeach
}

<*
 Name of a field that could not be populated and the fault raised while reading it.
*>
struct FieldError {
    String field;
    fault f;
}

<*
 Field failures collected on the current thread since initialization.
*>
alias ErrorList = List{FieldError};
tlocal ErrorContext error_ctx_storage;

struct ErrorContext {
    Allocator allocator;
    ErrorList errors;
}

tlocal ErrorContext* error_ctx = null;

<*
 Start collecting field failures on this thread. Reinitialization releases the preceding
 collection. Call free_errors() when finished.
 @param allocator : `Allocator for the thread-local error list.`
*>
fn void init_errors(Allocator allocator) {
    free_errors();
    error_ctx = &error_ctx_storage;
    error_ctx.allocator = allocator;
    error_ctx.errors.init(allocator);
}

<*
 Record a field and fault if collection is enabled. The field name is copied.
 @param field : `Field name to include in the error list.`
 @param f : `Fault raised while reading the field.`
*>
fn void push_error(String field, fault f) @private {
    if (error_ctx == null) return;
    error_ctx.errors.push({ field.copy(error_ctx.allocator), f });
}

<*
 Borrow the current ErrorList pointer. Returns null when disabled. Do not retain entries
 after free_errors() or init_errors().
 @return `Borrowed error list, or null when collection is disabled.`
*>
fn ErrorList* list_errors() {
    if (error_ctx == null) return null;
    return &error_ctx.errors;
}

<*
 Release the list and its field strings, and disable collection.
*>
fn void free_errors() {
    if (error_ctx == null) return;
    foreach (err : error_ctx.errors) mem::alloc::free(error_ctx.allocator, err.field);
    error_ctx.errors.free();
    error_ctx = null;
}

<*
 Assign the expression result or record its fault and assign the fallback.
 @param #v : `Destination for the result.`
 @param #expr : `Fallible expression to evaluate once.`
 @param field : `Field name to include in the error list.`
 @param #fallback : `Value to assign on failure.`
*>
macro void @try_field(#v, #expr, String field, #fallback) @private {
    var res = #expr;
    if (catch err = res) {
        linsys::push_error(field, err);
        #v = #fallback;
    } else {
        #v = res;
    }
}

<*
 Add a successful value. Failure or overflow records an error and leaves the accumulator
 unchanged.
 @param #v : `Unsigned accumulator to update.`
 @param #expr : `Fallible expression to evaluate once.`
 @param field : `Field name to include in the error list.`
 @param #fallback : `Unused. The accumulator is preserved on failure.`
*>
macro void @try_field_append(#v, #expr, String field, #fallback) @private {
    var res = #expr;
    if (catch err = res) {
        linsys::push_error(field, err);
    } else {
        if (res > ulong::max - #v) {
            linsys::push_error(field, linsys::PARSE_ERROR);
        } else {
            #v += res;
        }
    }
}

fn TcpState tcp_state(String hex) @private {
    switch (hex) {
        case "01": return TcpState.ESTABLISHED;
        case "02": return TcpState.SYN_SENT;
        case "03": return TcpState.SYN_RECV;
        case "04": return TcpState.FIN_WAIT1;
        case "05": return TcpState.FIN_WAIT2;
        case "06": return TcpState.TIME_WAIT;
        case "07": return TcpState.CLOSE;
        case "08": return TcpState.CLOSE_WAIT;
        case "09": return TcpState.LAST_ACK;
        case "0A": return TcpState.LISTEN;
        case "0B": return TcpState.CLOSING;
        default:   return TcpState.UNKNOWN;
    }
}


fn String ip_to_string(Allocator allocator, uint ip) @private {
    return string::format(
        allocator,
        "%d.%d.%d.%d",
        (ip >> 24) & 0xFF,
        (ip >> 16) & 0xFF,
        (ip >> 8) & 0xFF,
        ip & 0xFF
    );
}

fn String ip_to_string_v6(Allocator allocator, uint128 ip) @private {
    ushort[8] groups;
    for (int i = 0; i < 8; i++) {
        groups[i] = (ushort)((ip >> (i * 16)) & 0xFFFF);
    }
    return string::format(
        allocator,
        "%x:%x:%x:%x:%x:%x:%x:%x",
        groups[7],
        groups[6],
        groups[5],
        groups[4],
        groups[3],
        groups[2],
        groups[1],
        groups[0]
    );
}

fn uint? parse_addr(String hex) @private {
    if (hex.len != 8) return linsys::PARSE_ERROR~;

    foreach (c : hex) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
            || (c >= 'A' && c <= 'F'))) return linsys::PARSE_ERROR~;
    }

    uint word = (uint)hex.to_ulong(16)!;

    $if env::BIG_ENDIAN:
        return word;
    $else
        return ((word & 0xFF) << 24) | ((word & 0xFF00) << 8) | ((word & 0xFF0000) >> 8)
            | ((word >> 24) & 0xFF);
    $endif
}

fn uint128? parse_addr6(String hex) @private {
    if (hex.len != 32) return linsys::PARSE_ERROR~;

    uint128 result = 0;
    for (int i = 0; i < 4; i++) {
        uint word = parse_addr(hex[i * 8:8])!;
        result = (result << 32) | (uint128)word;
    }

    return result;
}

// Decode /proc/net's native-endian 32-bit words before allocating the string.
fn String? parse_ip(Allocator allocator, String hex, bool is_v6) @private {
    if (is_v6) return ip_to_string_v6(allocator, parse_addr6(hex)!);
    return ip_to_string(allocator, parse_addr(hex)!);
}

fn bool valid_interval(double seconds) @private {
    return math::is_finite(seconds) && seconds > 0.0;
}

fn ulong? checked_mul(ulong a, ulong b) @private {
    if (b != 0 && a > ulong::max / b) return linsys::PARSE_ERROR~;
    return a * b;
}

fn ulong? checked_add(ulong a, ulong b) @private {
    if (a > ulong::max - b) return linsys::PARSE_ERROR~;
    return a + b;
}

fn String? read_proc_stream(Allocator allocator, CFile stream) @private {
    char[4096] temp;
    DString builder = dstring::new_with_capacity(allocator, 4096);

    while (true) {
        usz n = libc::fread(&temp, 1, 4096, stream);
        if (n == 0) break;
        builder.append(temp[:n]);
    }

    if (libc::ferror(stream) != 0) {
        builder.free();
        return linsys::IO_ERROR~;
    }

    return builder.str_view();
}

fn String? read_file(File file) @private {
    return read_proc_stream(tmem, file.file);
}

fn String[] split_whitespace(String s) @private {
    List{String} parts;
    parts.init(tmem);

    usz start = 0;
    for (usz i = 0; i < s.len; i++) {
        char c = s[i];
        if (c != ' ' && c != '\t' && c != '\r' && c != '\n' && c != '\v' && c != '\f') continue;

        if (i > start) parts.push(s[start:i - start]);
        start = i + 1;
    }

    if (start < s.len) parts.push(s[start..]);
    return parts.array_view();
}

fn ulong? read_ulong_file(String path) @private => @pool() {
    File file = file::open(path, "r")!;
    defer (void)file.close();

    String content = read_file(file)!;
    return content.trim().to_ulong();
}

fn ulong? read_total_cpu_time() @private {
    SystemCpuSnapshot snap = system::cpu_snapshot()!;
    return snap.total;
}

fn fault errno_to_fault() @private {
    switch (libc::errno()) {
        case EACCES:
        case EPERM:
            return linsys::ACCESS_DENIED;

        case ENOENT:
        case ESRCH:
            return linsys::NOT_FOUND;

        case (Errno)38: // Linux ENOSYS
            return linsys::NOT_SUPPORTED;

        case EINVAL:
            return linsys::INVALID_ARGUMENT;

        default:
            return linsys::IO_ERROR;
    }
}


// for tests
macro void @tracker(; @body(alloc)) {
    @pool() {
        TrackingAllocator tracker;
        tracker.init(tmem);
        defer tracker.free();
        defer if (tracker.has_leaks()) tracker.print_report();
        {
            @body(&tracker);
        }

        tracker.print_report();
        assert(!tracker.has_leaks());
    };
}


fn void test_split_whitespace() @test {
    @pool() {
        String[] parts = split_whitespace("  a\tb\r\n  c ");
        assert(parts.len == 3);
        assert(parts[0] == "a" && parts[1] == "b" && parts[2] == "c");
    };
}

fn void test_proc_ip_addresses() @test {
    @pool() {
        $if env::BIG_ENDIAN:
            assert(parse_ip(tmem, "7F000001", false)!! == "127.0.0.1");
            assert(parse_ip(tmem, "00000000000000000000000000000001", true)!! == "0:0:0:0:0:0:0:1");
        $else
            assert(parse_ip(tmem, "0100007F", false)!! == "127.0.0.1");
            assert(parse_ip(tmem, "00000000000000000000000001000000", true)!! == "0:0:0:0:0:0:0:1");
            assert(parse_ip(
                tmem,
                "B80D0120785634120000000001000000",
                true
            )!! == "2001:db8:1234:5678:0:0:0:1");
        $endif

        if (catch err = parse_ip(tmem, "Z100007F", false)) {
            assert(err == linsys::PARSE_ERROR);
        } else {
            assert(false);
        }
        if (catch err = parse_ip(tmem, "0", true)) {
            assert(err == linsys::PARSE_ERROR);
        } else {
            assert(false);
        }
    };
}

fn void test_error_context_reinit() @test {
    @tracker(; Allocator alloc) {
        init_errors(alloc);
        defer free_errors();

        push_error("field", PARSE_ERROR);
        assert(list_errors().len() == 1);

        init_errors(alloc);
        assert(list_errors().len() == 0);
    };
}

fn String unescape_mount_field(Allocator allocator, String input) @private {
    char[] output = mem::alloc::alloc_array(allocator, char, input.len);

    usz i = 0;
    usz j = 0;

    while (i < input.len) {
        if (input[i] == '\\' && i + 3 < input.len) {
            char a = input[i + 1];
            char b = input[i + 2];
            char c = input[i + 3];

            if (a >= '0' && a <= '7' && b >= '0' && b <= '7' && c >= '0' && c <= '7') {
                output[j++] = (char)(((a - '0') << 6) | ((b - '0') << 3) | (c - '0'));

                i += 4;
                continue;
            }
        }

        output[j++] = input[i++];
    }

    String result = ((String)output[:j]).copy(allocator);
    mem::alloc::free(allocator, output);

    return result;
}
