import std::os;
import std::io::file;
import std::collections::list;
import libc;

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
    INVALID_LENGTH;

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
 Start collecting field failures on this thread. Call free_errors() before starting another
 collection.
 @param allocator : `Allocator for the thread-local error list.`
*>
fn void init_errors(Allocator allocator) {
    error_ctx = &error_ctx_storage;
    error_ctx.allocator = allocator;
    error_ctx.errors.init(allocator);
}

<*
 Record a field and fault if collection is enabled.
 @param field : `Field name to include in the error list.`
 @param f : `Fault raised while reading the field.`
*>
fn void push_error(String field, fault f) @private {
    if (error_ctx == null) return;
    error_ctx.errors.push({ field, f });
}

<*
 Borrow the current ErrorList pointer. Returns null when disabled.
 @return `Borrowed error list, or null when collection is disabled.`
*>
fn ErrorList* list_errors() {
    if (error_ctx == null) return null;
    return &error_ctx.errors;
}

<*
 Release the list and disable collection.
*>
fn void free_errors() {
    if (error_ctx == null) return;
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
        default: return TcpState.UNKNOWN;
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

fn uint parse_addr(String hex) @private {
    uint i = (uint)hex.to_long(16) ?? 0;
    return ((i & 0xFF) << 24) | ((i & 0xFF00) << 8) | ((i & 0xFF0000) >> 8) | ((i >> 24) & 0xFF);
}

fn uint128 parse_addr6(String hex) @private {
    if (hex.len != 32) return (uint128)0;
    uint128 result = 0;
    for (int i = 0; i < 4; i++) {
        uint word = (uint)(hex[i * 8:8].to_long(16) ?? 0);
        result |= (uint128)word << (i * 32);
    }
    return result;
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
    char[4096] temp;
    DString builder = dstring::new_with_capacity(tmem, 4096);

    while (true) {
        sz n = file.read(&temp)!;
        if (n == 0) break;
        builder.append(temp[:n]);
    }

    return builder.str_view();
}

fn String[] split_whitespace(String s) @private {
    List{String} parts;
    parts.init(tmem);

    foreach (word : s.split(tmem, " ")) {
        if (word.len > 0) parts.push(word);
    }

    return parts.array_view();
}

fn ulong? read_ulong_file(String path) @private {
    File file = file::open(path, "r")!;
    defer (void)file.close();
    return io::treadline(&file)!.trim().to_ulong();
}

fn ulong? read_total_cpu_time() @private => @pool() {
    File file = file::open("/proc/stat", "r")!;
    defer (void)file.close();
    String line = linsys::read_file(file)!;

    sz i = line.index_of("cpu ")!;
    if (i == -1) return 0;

    String[] split = linsys::split_whitespace(line[(i + 4)..].trim());

    if (split.len < 8) return 0;

    return split[0].to_ulong()! + split[1].to_ulong()! + split[2].to_ulong()!
        + split[3].to_ulong()!
        + split[4].to_ulong()!
        + split[5].to_ulong()!
        + split[6].to_ulong()!
        + split[7].to_ulong()!;
}

fn fault errno_to_fault() @private {
    switch (libc::errno()) {
        case EACCES:
        case EPERM:
            return linsys::ACCESS_DENIED;

        case ENOENT:
        case ESRCH:
            return linsys::NOT_FOUND;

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
        assert (!tracker.has_leaks());
    };
}
