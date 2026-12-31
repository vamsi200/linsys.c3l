module linsys::process;
import linsys @public;
import std::io;
import std::io::file;
import libc;
import std::core::string;
import std::collections::list;
import std::collections::set;
import std::net;
import std::os::posix;
import std::thread;
import std::math;

struct ProcContext @private {
    int pid;
    int dirfd;
}

<*
 Process identity, parent ID, name and current state.
*>
struct Process {
    int pid;
    int ppid;
    String name;
    ProcState state;
}

<*
 Process state observed at the time of the query.
*>
enum ProcState {
    RUNNING,
    SLEEPING,
    DISK_SLEEP,
    ZOMBIE,
    STOPPED,
    TRACING_STOP,
    DEAD,
    IDLE,
    PARKED,
    WAKE_KILL,
    WAKING,
    UNKNOWN
}

<*
 Virtual address range mapped into a process and its access permissions.
*>
struct MemoryMap {
    String address_range;
    char[4] perms;
    long offset;
    char[9] device;
    long inode;
    String pathname;
}

<*
 Process details that may be partially populated when individual field reads fail.
 Check uid_valid and gid_valid before using the unsigned UID and GID.
*>
struct ProcessInfo {
    Process process;
    String exe_path;
    String cmdline;
    String terminal;
    uint uid;
    uint gid;
    int threads;
    ulong vm_size;
    ulong vm_rss;
    bool uid_valid;
    bool gid_valid;
}

<*
 CPU time in seconds spent in user and kernel mode by a task and its children.
*>
struct CpuTimes {
    double user;
    double system;
    double children_user;
    double children_system;
}

<*
 Cumulative process I/O counters. read_count and write_count count I/O syscalls;
 read_chars and write_chars count bytes passed to those calls. read_bytes and write_bytes
 count storage I/O bytes; cancelled_write_bytes counts cancelled writeback bytes.
*>
struct IoCounters {
    ulong read_count;
    ulong write_count;
    ulong read_bytes;
    ulong write_bytes;
    ulong read_chars;
    ulong write_chars;
    ulong cancelled_write_bytes;
}

<*
 Descriptor number, file path and access mode.
*>
struct OpenFile {
    int fd;
    String path;
    String mode;
}

<*
 Local and remote socket endpoints, transport protocol and socket state.
*>
struct Connection {
    String local_addr;
    int local_port;
    String remote_addr;
    int remote_port;
    TcpState state;
    Protocol protocol;
}

<*
 Transport and address family used to select a Linux socket table.
*>
enum Protocol {
    TCP,
    UDP,
    TCP6,
    UDP6,
}

<*
 Socket state reported by the kernel.
*>
enum TcpState {
    ESTABLISHED,
    SYN_SENT,
    SYN_RECV,
    FIN_WAIT1,
    FIN_WAIT2,
    TIME_WAIT,
    CLOSE,
    CLOSE_WAIT,
    LAST_ACK,
    LISTEN,
    CLOSING,
    UNKNOWN
}

<*
 Soft and hard limits for one resource.
*>
struct RLimit {
    ulong soft;
    ulong hard;
}

<*
 Thread ID and cumulative CPU time.
*>
struct ThreadInfo {
    int tid;
    CpuTimes cpu_times;
}

<*
 One key and value from a process environment.
*>
struct EnvVar {
    String key;
    String value;
}

<*
 Named resource limit for a process.
*>
struct RLimitEntry {
    String name;
    RLimit limit;
}

<*
 Process identity in the current procfs, consisting of PID and start ticks since boot.
 Do not persist this identity across reboots.
*>
struct ProcessId {
    int pid;
    ulong start_ticks;
}

<*
 Process CPU time in seconds and system clock ticks sampled together for utilization
 calculations. id identifies the process instance.
*>
struct CpuSnapshot {
    double proc_time;
    ulong total_time;
    ProcessId id;
}

<*
 Process identity and CPU baseline updated on successful queries or counter resets.
 Sampling fails if the original process exits or the PID is reused.
*>
struct ProcessPoller {
    int pid;
    CpuSnapshot last_snapshot;
}

const CInt O_RDONLY    = 0x0000;
const CInt O_DIRECTORY = 0x10000;
const CInt O_CLOEXEC   = 0x80000;

extern fn CInt open(ZString pathname, CInt flags) @private;
extern fn CInt openat(CInt dirfd, ZString pathname, CInt flags) @private;
extern fn CInt close(CInt fd) @private;

fn ProcContext? open_proc_context(int pid) @private => @pool() {
    if (pid <= 0) return linsys::INVALID_ARGUMENT~;

    ZString path = string::tformat("/proc/%d", pid).zstr_tcopy();
    CInt fd      = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) {
        return linsys::errno_to_fault()~;
    }

    ProcContext ctx = { .pid = pid, .dirfd = fd };

    return ctx;
}

fn void close_proc_context(ProcContext ctx) @private {
    (void)close(ctx.dirfd);
}

<*
 Read process identity, paths, credentials and memory details. Individual fields can be missing.
 Enable field error collection to inspect partial failures.
 @param allocator : `Allocator for the returned data.`
 @param pid : `Process ID to inspect.`
 @return `ProcessInfo owned by the caller, or a fault. Release with free(allocator).`
 @require pid > 0 : "pid must be positive"
*>
fn ProcessInfo? info(Allocator allocator, int pid) => @pool() {
    ProcContext ctx = open_proc_context(pid)!;
    defer close_proc_context(ctx);

    CFile stream = open_proc_stream(ctx, "status")!;
    defer (void)libc::fclose(stream);

    ProcessInfo proc = { };
    bool completed   = false;
    defer if (!completed) proc.free(allocator);

    Process p       = { .pid = pid, .state = ProcState.UNKNOWN };

    bool found_name = false;
    bool found_pid  = false;

    defer if (!completed) p.free(allocator);

    String? lines = linsys::read_proc_stream(tmem, stream);
    if (catch lines) return linsys::IO_ERROR~;

    foreach (line : lines.tsplit("\n")) {
        sz? idx = line.index_of_char(':');
        if (catch idx) continue;
        if (idx == -1) continue;

        String key  = line[:idx].trim();
        String data = line[idx + 1..].trim();

        switch (key) {
            case "Threads":
                linsys::@try_field(proc.threads, data.to_int(), "processinfo::threads", 0);

            case "Uid":
                String[] values = linsys::split_whitespace(data);
                if (values.len > 0) {
                    if (try uint uid = values[0].to_uint()) {
                        proc.uid = uid;
                        proc.uid_valid = true;
                    } else {
                        linsys::push_error("processinfo::uid", linsys::PARSE_ERROR);
                    }
                }

            case "Gid":
                String[] values = linsys::split_whitespace(data);
                if (values.len > 0) {
                    if (try uint gid = values[0].to_uint()) {
                        proc.gid = gid;
                        proc.gid_valid = true;
                    } else {
                        linsys::push_error("processinfo::gid", linsys::PARSE_ERROR);
                    }
                }

            case "Pid":
                p.pid = data.to_int()!;
                found_pid = true;

            case "PPid":
                linsys::@try_field(p.ppid, data.to_int(), "processinfo::ppid", 0);

            case "Name":
                if (found_name) mem::alloc::free(allocator, p.name);
                p.name = data.copy(allocator);
                found_name = true;

            case "VmSize":
                String[] values = linsys::split_whitespace(data);
                if (values.len > 0) {
                    linsys::@try_field(
                        proc.vm_size,
                        kib_to_bytes(values[0]),
                        "processinfo::vmsize",
                        0
                    );
                }

            case "VmRSS":
                String[] values = linsys::split_whitespace(data);
                if (values.len > 0) {
                    linsys::@try_field(
                        proc.vm_rss,
                        kib_to_bytes(values[0]),
                        "processinfo::vmrss",
                        0
                    );
                }

            case "State":
                if (data.len > 0) {
                    p.state = proc_state((char)data[0]);
                } else {
                    p.state = ProcState.UNKNOWN;
                    linsys::push_error("processinfo::state", linsys::PARSE_ERROR);
                }

            default:
                continue;
        }
    }

    if (!found_pid || !found_name || p.pid != pid) return linsys::PARSE_ERROR~;

    linsys::@try_field(proc.exe_path, read_exe_helper(allocator, ctx), "exe", "".copy(allocator));
    linsys::@try_field(
        proc.cmdline,
        read_cmdline_helper(allocator, ctx),
        "cmdline",
        "".copy(allocator)
    );
    linsys::@try_field(
        proc.terminal,
        terminal_helper(allocator, ctx),
        "terminal",
        "".copy(allocator)
    );

    proc.process = p;
    completed = true;
    return proc;
}

<*
 Release the fields owned by this ProcessInfo value.
 @param allocator : `Allocator used to create the value.`
*>
fn void ProcessInfo.free(self, Allocator allocator) {
    linsys::free_fields(self, allocator);
    linsys::free_fields(self.process, allocator);
}

fn ProcState proc_state(char c) @private {
    switch (c) {
        case 'R': return ProcState.RUNNING;
        case 'S': return ProcState.SLEEPING;
        case 'D': return ProcState.DISK_SLEEP;
        case 'Z': return ProcState.ZOMBIE;
        case 'T': return ProcState.STOPPED;
        case 't': return ProcState.TRACING_STOP;
        case 'X': return ProcState.DEAD;
        case 'I': return ProcState.IDLE;
        case 'P': return ProcState.PARKED;
        case 'K': return ProcState.WAKE_KILL;
        case 'W': return ProcState.WAKING;
        default:  return ProcState.UNKNOWN;
    }
}

fn Process? proc_helper(Allocator allocator, ProcContext ctx) @private => @pool() {
    Process p       = { .pid = ctx.pid, .state = ProcState.UNKNOWN };
    bool found_name = false;
    bool found_pid  = false;
    bool completed  = false;
    defer if (!completed) p.free(allocator);

    CFile stream = open_proc_stream(ctx, "status")!;
    defer (void)libc::fclose(stream);

    char[4096] buf;

    while (true) {
        ZString raw_line = libc::fgets(&buf, 4096, stream);
        if (raw_line == null) break;

        String line = raw_line.str_view();

        long? idx = line.index_of_char(':');
        if (catch idx) continue;
        if (idx == -1) continue;

        String key  = line[:idx].trim();
        String data = line[idx + 1..].trim();

        switch (key) {
            case "Pid":
                p.pid = data.to_int()!;
                found_pid = true;

            case "PPid":
                linsys::@try_field(p.ppid, data.to_int(), "process::ppid", 0);

            case "Name":
                if (found_name) mem::alloc::free(allocator, p.name);
                p.name = data.copy(allocator);
                found_name = true;

            case "State":
                if (data.len > 0) {
                    p.state = proc_state((char)data[0]);
                }

            default:
                continue;
        }
    }

    if (libc::ferror(stream) != 0) {
        return linsys::IO_ERROR~;
    }

    if (!found_pid || !found_name || p.pid != ctx.pid) return linsys::PARSE_ERROR~;

    completed = true;
    return p;
}

<*
 Read just the PID, parent, name and state.
 @param allocator : `Allocator for the returned data.`
 @param pid : `Process ID to inspect.`
 @return `Process owned by the caller, or a fault. Release with free(allocator).`
 @require pid > 0 : "pid must be positive"
*>
fn Process? proc(Allocator allocator, int pid) => @pool() {
    ProcContext ctx = open_proc_context(pid)!;
    defer close_proc_context(ctx);

    return proc_helper(allocator, ctx);
}

<*
 Free each element and the backing slice.
 @param allocator : `Allocator used to create the value.`
*>
fn void Process[].free(self, Allocator allocator) => linsys::free_slice(self, allocator);

<*
 Release the fields owned by this Process value.
 @param allocator : `Allocator used to create the value.`
*>
fn void Process.free(self, Allocator allocator) => linsys::free_fields(self, allocator);

fn CFile? open_proc_stream(ProcContext ctx, ZString filename) @private {
    CInt fd = openat(ctx.dirfd, filename, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return linsys::errno_to_fault()~;
    }

    CFile stream = libc::fdopen(fd, "r");

    if (stream == null) {
        fault err = linsys::errno_to_fault();
        (void)close(fd);
        return err~;
    }

    return stream;
}

fn String? read_cmdline_helper(Allocator allocator, ProcContext ctx) @private => @pool() {
    CFile stream = open_proc_stream(ctx, "cmdline")!;
    defer (void)libc::fclose(stream);

    DString content;
    content.init(tmem);
    defer content.free();

    char[4096] buf;

    while (true) {
        usz n = libc::fread(&buf, 1, 4096, stream);
        if (n == 0) break;
        content.append(buf[:n]);
    }

    if (libc::ferror(stream) != 0) return linsys::IO_ERROR~;

    if (content.len() == 0) return "".copy(allocator);

    String result = content.str_view();

    for (usz i = 0; i < result.len; i++) {
        if (result[i] == '\0') result[i] = ' ';
    }

    return result.trim_right().copy(allocator);
}

<*
 Read the command line.
 @param allocator : `Allocator for the returned data.`
 @param pid : `Process ID to inspect.`
 @return `Command line in caller-allocated storage, or a fault.`
 @require pid > 0 : "pid must be positive"
*>
fn String? read_cmdline(Allocator allocator, int pid) => @pool() {
    ProcContext ctx = open_proc_context(pid)!;
    defer close_proc_context(ctx);

    return read_cmdline_helper(allocator, ctx);
}

fn String? readlink_alloc(Allocator allocator, ZString path) @private {
    int capacity = 256;

    while (true) {
        char* buf = mem::alloc::malloc(allocator, capacity);
        sz n      = libc::readlink(path, buf, (usz)capacity);

        if (n < 0) {
            fault err = linsys::errno_to_fault();
            mem::alloc::free(allocator, buf);
            return err~;
        }

        if ((usz)n < (ulong)capacity) {
            if (n == 0) {
                mem::alloc::free(allocator, buf);
                return "".copy(allocator);
            }
            return (String)buf[0..(usz)n - 1];
        }

        mem::alloc::free(allocator, buf);

        if (capacity >= 1024 * 1024) {
            return linsys::IO_ERROR~;
        }

        capacity *= 2;
    }
}

extern fn sz readlinkat(CInt dirfd, ZString pathname, char* buf, usz bufsiz);

fn String? read_exe_helper(Allocator allocator, ProcContext ctx) @private {
    return readlinkat_alloc(allocator, ctx.dirfd, "exe");
}

<*
 Resolve the executable link.
 @param allocator : `Allocator for the returned data.`
 @param pid : `Process ID to inspect.`
 @return `Executable path in caller-allocated storage, or a fault.`
 @require pid > 0 : "pid must be positive"
*>
fn String? read_exe(Allocator allocator, int pid) {
    ProcContext ctx = open_proc_context(pid)!;
    defer close_proc_context(ctx);

    return read_exe_helper(allocator, ctx);
}

<*
 List visible numeric process IDs.
 @param allocator : `Allocator for the returned data.`
 @return `Visible process IDs in caller-allocated storage, or a fault.`
*>
fn int[]? list_pids(Allocator allocator) => @pool() {
    List{int} pids;

    pids.init(allocator);
    defer pids.free();
    Path p        = io::path::new(tmem, "/proc")!;
    PathList list = io::path::ls(tmem, p)!;
    foreach (l : list) {
        if (try int pid = l.file_tbasename().to_int()) {
            pids.push(pid);
        }
    }
    return pids.to_array(allocator);
}

<*
 Check whether the PID is visible now.
 @param pid : `Process ID to inspect.`
 @return `True if the process is currently visible.`
 @require pid > 0 : "pid must be positive"
*>
fn bool exists(int pid) => @pool() {
    String path = string::tformat("/proc/%d", pid);
    return pid > 0 && os::native_file_or_dir_exists(path);
}

<*
 Resolve the working directory.
 @param allocator : `Allocator for the returned data.`
 @param pid : `Process ID to inspect.`
 @return `Working directory path in caller-allocated storage, or a fault.`
 @require pid > 0 : "pid must be positive"
*>
fn String? cwd(Allocator allocator, int pid) => @pool() {
    ProcContext ctx = open_proc_context(pid)!;
    defer close_proc_context(ctx);

    return readlinkat_alloc(allocator, ctx.dirfd, "cwd");
}

fn String? read_environ_helper(Allocator allocator, ProcContext ctx) @private {
    CFile stream = open_proc_stream(ctx, "environ")!;
    defer (void)libc::fclose(stream);

    return linsys::read_proc_stream(allocator, stream);
}

<*
 Read environment key/value pairs.
 @param allocator : `Allocator for the returned data.`
 @param pid : `Process ID to inspect.`
 @return `EnvVar records owned by the caller, or a fault. Release with free(allocator).`
 @require pid > 0 : "pid must be positive"
*>
fn EnvVar[]? environ(Allocator allocator, int pid) => @pool() {
    ProcContext ctx = open_proc_context(pid)!;
    defer close_proc_context(ctx);

    String content = read_environ_helper(tmem, ctx)!;

    List{EnvVar} ev;
    ev.init(allocator);
    bool transferred = false;
    defer {
        if (!transferred) foreach (item : ev) item.free(allocator);
        ev.free();
    }

    foreach (line : content.split(tmem, "\0")) {
        long? idx = line.index_of_char('=');
        if (catch idx) continue;

        ev.push({ .key = line[:idx].copy(allocator), .value = line[idx + 1..].copy(allocator) });
    }

    EnvVar[] output = ev.to_array(allocator);
    transferred = true;
    return output;
}

<*
 Free each element and the backing slice.
 @param allocator : `Allocator used to create the value.`
*>
fn void EnvVar[].free(self, Allocator allocator) => linsys::free_slice(self, allocator);

<*
 Release the fields owned by this EnvVar value.
 @param allocator : `Allocator used to create the value.`
*>
fn void EnvVar.free(self, Allocator allocator) => linsys::free_fields(self, allocator);

<*
 Look up one environment variable.
 @param allocator : `Allocator for the returned data.`
 @param pid : `Process ID to inspect.`
 @param key : `Environment variable name.`
 @return `Variable value in caller-allocated storage, or a fault.`
 @require pid > 0 : "pid must be positive"
 @require key.len > 0 : "key must not be empty"
*>
fn String? environ_get(Allocator allocator, int pid, String key) => @pool() {
    ProcContext ctx = open_proc_context(pid)!;
    defer close_proc_context(ctx);

    String content = read_environ_helper(tmem, ctx)!;

    foreach (line : content.split(tmem, "\0")) {
        long? idx = line.index_of_char('=');
        if (catch idx) continue;

        if (line[:idx] == key) {
            return line[idx + 1..].copy(allocator);
        }
    }

    return linsys::NOT_FOUND~;
}

<*
 Resolve file descriptor targets, including non-file targets. Release each string before
 releasing the slice.
 @param allocator : `Allocator for the returned data.`
 @param pid : `Process ID to inspect.`
 @return `Resolved descriptor targets in caller-allocated storage, or a fault.`
 @require pid > 0 : "pid must be positive"
*>
fn String[]? fd_paths(Allocator allocator, int pid) => @pool() {
    ProcContext ctx = open_proc_context(pid)!;
    defer close_proc_context(ctx);

    List{String} fds;
    fds.init(allocator);
    bool transferred = false;
    defer {
        if (!transferred) foreach (item : fds) mem::alloc::free(allocator, item);
        fds.free();
    }

    foreach (fd : fds_helper(tmem, ctx)!) {
        ZString path = string::tformat("fd/%d", fd).zstr_tcopy();
        if (try String target = readlinkat_alloc(allocator, ctx.dirfd, path)) {
            fds.push(target);
        } else {
            linsys::push_error("fd_paths::link", linsys::READ_LINK_ERROR);
        }
    }

    String[] output = fds.to_array(allocator);
    transferred = true;
    return output;
}

extern fn void* fdopendir(CInt fd) @private;

fn int[]? fds_helper(Allocator allocator, ProcContext ctx) @private => @pool() {
    CInt fd = openat(ctx.dirfd, "fd", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) {
        return linsys::errno_to_fault()~;
    }

    void* dir = fdopendir(fd);
    if (dir == null) {
        (void)close(fd);
        return linsys::IO_ERROR~;
    }
    defer (void)posix::closedir((DIRPtr)dir);

    List{int} fds;
    fds.init(allocator);
    defer fds.free();

    while (posix::Posix_dirent* entry = posix::readdir((DIRPtr)dir)) {
        String name = ((ZString)&entry.name).str_view();

        if (try int ifd = name.to_int()) {
            fds.push(ifd);
        }
    }

    return fds.to_array(allocator);
}

<*
 List descriptor numbers.
 @param allocator : `Allocator for the returned data.`
 @param pid : `Process ID to inspect.`
 @return `Descriptor numbers in caller-allocated storage, or a fault.`
 @require pid > 0 : "pid must be positive"
*>
fn int[]? fds(Allocator allocator, int pid) => @pool() {
    ProcContext ctx = open_proc_context(pid)!;
    defer close_proc_context(ctx);

    return fds_helper(allocator, ctx);
}

<*
 List mapped address ranges and permissions.
 @param allocator : `Allocator for the returned data.`
 @param pid : `Process ID to inspect.`
 @return `MemoryMap records owned by the caller, or a fault. Release with free(allocator).`
 @require pid > 0 : "pid must be positive"
*>
fn MemoryMap[]? maps(Allocator allocator, int pid) => @pool() {
    ProcContext ctx = open_proc_context(pid)!;
    defer close_proc_context(ctx);

    CFile stream = open_proc_stream(ctx, "maps")!;
    defer (void)libc::fclose(stream);

    String content = linsys::read_proc_stream(tmem, stream)!;

    List{MemoryMap} mm;
    mm.init(allocator);
    bool transferred = false;
    defer {
        if (!transferred) foreach (item : mm) item.free(allocator);
        mm.free();
    }

    foreach (line : content.split(tmem, "\n")) {
        if (line.len == 0) continue;

        String[] split = linsys::split_whitespace(line);

        if (split.len < 5) {
            linsys::push_error("memorymap::maps", linsys::PARSE_ERROR);
            continue;
        }

        if (split[1].len < 4) {
            linsys::push_error("memorymap::perms", linsys::PARSE_ERROR);
            continue;
        }

        MemoryMap entry = { };

        entry.address_range = split[0].copy(allocator);
        mem::copy(&entry.perms, split[1].ptr, math::min(split[1].len, entry.perms.len));
        mem::copy(&entry.device, split[3].ptr, math::min(split[3].len, entry.device.len));

        linsys::@try_field(entry.offset, split[2].to_long(16), "memorymap::offset", 0);
        linsys::@try_field(entry.inode, split[4].to_long(), "memorymap::inode", 0);

        if (split.len > 5) {
            // Keep spaces in the pathnamem only the leading column separator is padding.
            usz offset = (usz)(split[5].ptr - line.ptr);
            entry.pathname = line[offset..].copy(allocator);
        }

        mm.push(entry);
    }

    MemoryMap[] output = mm.to_array(allocator);
    transferred = true;
    return output;
}

<*
 Release the fields owned by this MemoryMap value.
 @param allocator : `Allocator used to create the value.`
*>
fn void MemoryMap.free(self, Allocator allocator) => linsys::free_fields(self, allocator);

<*
 Free each element and the backing slice.
 @param allocator : `Allocator used to create the value.`
*>
fn void MemoryMap[].free(self, Allocator allocator) => linsys::free_slice(self, allocator);

struct FlagInfo {
    int flag;
    String name;
}

fn String flags_to_mode(int flags, Allocator allocator) @private => @pool() {
    String access;

    switch (flags & 3) {
        case 0:  access = "r";
        case 1:  access = "w";
        case 2:  access = "rw";
        default: access = "?";
    }

    FlagInfo[*] infos = {
        { 0o02000, "append" }, // O_APPEND
        { 0o04000, "nonblock" }, // O_NONBLOCK
        { 0o010000, "dsync" }, // O_DSYNC
        { 0o020000, "async" }, // O_ASYNC
        { 0o040000, "direct" }, // O_DIRECT
        { 0o100000, "largefile" }, // O_LARGEFILE
        { 0o1000000, "noatime" }, // O_NOATIME
    };

    DString result = dstring::new_with_capacity(tmem, 32);

    result.append(access);

    foreach (info : infos) {
        if (flags & info.flag) {
            result.append_char('+');
            result.append(info.name);
        }
    }

    return result.copy_str(allocator);
}

fn String? readlinkat_alloc(Allocator allocator, CInt dirfd, ZString path) @private {
    sz capacity = 256;

    while (true) {
        char* buf = mem::alloc::malloc(allocator, capacity);

        sz n = readlinkat(dirfd, path, buf, (usz)capacity);

        if (n < 0) {
            fault err = linsys::errno_to_fault();
            mem::alloc::free(allocator, buf);
            return err~;
        }

        if ((usz)n < (ulong)capacity) {
            if (n == 0) {
                mem::alloc::free(allocator, buf);
                return "".copy(allocator);
            }
            String result = (String)buf[0..(usz)n - 1];
            return result;
        }

        mem::alloc::free(allocator, buf);

        if (capacity > 1024 * 1024) {
            return linsys::IO_ERROR~;
        }

        capacity *= 2;
    }
}

<*
 Read open file records.
 @param allocator : `Allocator for the returned data.`
 @param pid : `Process ID to inspect.`
 @return `OpenFile records owned by the caller, or a fault. Release with free(allocator).`
 @require pid > 0 : "pid must be positive"
*>
fn OpenFile[]? open_files(Allocator allocator, int pid) => @pool() {
    ProcContext ctx = open_proc_context(pid)!;
    defer close_proc_context(ctx);

    List{OpenFile} of;
    of.init(allocator);
    bool all_transferred = false;
    defer {
        if (!all_transferred) foreach (item : of) item.free(allocator);
        of.free();
    }

    int[] fd_list = fds_helper(tmem, ctx)!;

    foreach (fd : fd_list) {
        String fd_name = string::tformat("fd/%d", fd);

        String? target = readlinkat_alloc(allocator, ctx.dirfd, fd_name.zstr_tcopy());

        if (catch target) {
            linsys::push_error("openfile::fd_link", linsys::IO_ERROR);
            continue;
        }

        if (!target.starts_with("/") || target.ends_with(" (deleted)")) {
            mem::alloc::free(allocator, target);
            continue;
        }

        OpenFile entry = { .fd = fd, .path = target };


        {
            bool transferred = false;
            defer if (!transferred) entry.free(allocator);

            String info_name = string::tformat("fdinfo/%d", fd);

            CFile? maybe_stream = open_proc_stream(ctx, info_name.zstr_tcopy());

            if (catch err = maybe_stream) {
                linsys::push_error("openfile::fdinfo", err);
                continue;
            }

            CFile stream = maybe_stream;
            defer (void)libc::fclose(stream);

            String? maybe_content = linsys::read_proc_stream(tmem, stream);

            if (catch err = maybe_content) {
                linsys::push_error("openfile::fdinfo", err);
                continue;
            }

            foreach (line : maybe_content.split(tmem, "\n")) {
                line = line.trim();

                if (!line.starts_with("flags:")) continue;

                String flags_str = line["flags:".len..].trim();

                if (try int flags = flags_str.to_int(8)) {
                    entry.mode = flags_to_mode(flags, allocator);
                }

                break;
            }

            of.push(entry);
            transferred = true;
        }
    }

    OpenFile[] output = of.to_array(allocator);
    all_transferred = true;
    return output;
}


<*
 Free each element and the backing slice.
 @param allocator : `Allocator used to create the value.`
*>
fn void OpenFile[].free(self, Allocator allocator) => linsys::free_slice(self, allocator);

<*
 Release the fields owned by this OpenFile value.
 @param allocator : `Allocator used to create the value.`
*>
fn void OpenFile.free(self, Allocator allocator) => linsys::free_fields(self, allocator);

fn ulong[]? socket_inodes(Allocator allocator, ProcContext ctx) @private => @pool() {
    int[] fd_list = fds_helper(tmem, ctx)!;

    List{ulong} inodes;
    inodes.init(allocator);
    defer inodes.free();

    foreach (fd : fd_list) {
        @pool() {
            String fd_name = string::tformat("fd/%d", fd);

            String? target = readlinkat_alloc(allocator, ctx.dirfd, fd_name.zstr_tcopy());
            if (catch err = target) {
                linsys::push_error("connection::fd_link", err);
                continue;
            }

            defer mem::alloc::free(allocator, target);

            if (!target.starts_with("socket:[") || !target.ends_with("]")) {
                continue;
            }

            sz start = target.index_of_char('[')!;
            sz end   = target.index_of_char(']')!;

            String number = target[start + 1..end - 1];

            if (try ulong inode = number.to_ulong()) {
                bool exists = false;

                foreach (existing : inodes) {
                    if (existing == inode) {
                        exists = true;
                        break;
                    }
                }

                if (!exists) inodes.push(inode);
            } else {
                linsys::push_error("connection::socket_inode", linsys::PARSE_ERROR);
            }
        };
    }

    return inodes.to_array(allocator);
}

fn bool contains_socket_inode(ulong[] inodes, ulong inode) @private {
    foreach (item : inodes) {
        if (item == inode) return true;
    }

    return false;
}

fn void? read_connections(
    Allocator allocator,
    ProcContext ctx,
    Protocol proto,
    ulong[] socket_ids,
    List{Connection}* out
) @private => @pool() {
    String filename;

    switch (proto) {
        case TCP:  filename = "net/tcp";
        case UDP:  filename = "net/udp";
        case TCP6: filename = "net/tcp6";
        case UDP6: filename = "net/udp6";
    }

    CFile stream = open_proc_stream(ctx, filename.zstr_tcopy())!;
    defer (void)libc::fclose(stream);

    String content = linsys::read_proc_stream(tmem, stream)!;

    bool is_v6 = proto == Protocol.TCP6 || proto == Protocol.UDP6;

    foreach (i, line : content.split(tmem, "\n")) {
        if (i == 0 || line.len == 0) continue;

        String[] raw = linsys::split_whitespace(line.trim());

        usz n = 0;
        foreach (f : raw) {
            if (f.len > 0) raw[n++] = f;
        }

        if (n < 10) {
            linsys::push_error("connection::line", linsys::PARSE_ERROR);
            continue;
        }

        ulong? maybe_inode = raw[9].to_ulong();

        if (catch err = maybe_inode) {
            linsys::push_error("connection::inode", err);
            continue;
        }

        ulong inode = maybe_inode;

        if (!contains_socket_inode(socket_ids, inode)) {
            continue;
        }

        sz? colon_l = raw[1].index_of_char(':');
        sz? colon_r = raw[2].index_of_char(':');

        if (catch colon_l) {
            linsys::push_error("connection::local_addr", linsys::PARSE_ERROR);
            continue;
        }

        if (catch colon_r) {
            linsys::push_error("connection::remote_addr", linsys::PARSE_ERROR);
            continue;
        }

        long? maybe_lp = raw[1][colon_l + 1..].to_long(16);
        long? maybe_rp = raw[2][colon_r + 1..].to_long(16);

        if (catch err = maybe_lp) {
            linsys::push_error("connection::local_port", err);
            continue;
        }

        if (catch err = maybe_rp) {
            linsys::push_error("connection::remote_port", err);
            continue;
        }

        long local_port  = maybe_lp;
        long remote_port = maybe_rp;

        if (local_port < 0 || local_port > 65535 || remote_port < 0 || remote_port > 65535) {
            linsys::push_error("connection::port", linsys::PARSE_ERROR);
            continue;
        }

        String? local  = linsys::parse_ip(tmem, raw[1][:colon_l], is_v6);
        String? remote = linsys::parse_ip(tmem, raw[2][:colon_r], is_v6);

        if (catch local, remote) {
            linsys::push_error("connection::address", linsys::PARSE_ERROR);
            continue;
        }

        out.push(
            {
                .local_addr = local.copy(allocator),
                .remote_addr = remote.copy(allocator),
                .local_port = (int)local_port,
                .remote_port = (int)remote_port,
                .state = linsys::tcp_state(raw[3]),
                .protocol = proto,
            }
        );
    }
}

<*
 List sockets associated with this PID.
 @param allocator : `Allocator for the returned data.`
 @param pid : `Process ID to inspect.`
 @return `Connection records owned by the caller, or a fault. Release with free(allocator).`
 @require pid > 0 : "pid must be positive"
*>
fn Connection[]? connections(Allocator allocator, int pid) => @pool() {
    ProcContext ctx = open_proc_context(pid)!;
    defer close_proc_context(ctx);

    ulong[] inodes = socket_inodes(tmem, ctx)!;

    List{Connection} list;
    list.init(allocator);

    bool transferred = false;

    defer {
        if (!transferred) {
            foreach (entry : list) {
                entry.free(allocator);
            }
        }

        list.free();
    }

    if (inodes.len == 0) {
        Connection[] result = list.to_array(allocator);
        transferred = true;
        return result;
    }

    if (catch err = read_connections(allocator, ctx, Protocol.TCP, inodes, &list)) {
        linsys::push_error("connections::tcp", err);
    }
    if (catch err = read_connections(allocator, ctx, Protocol.UDP, inodes, &list)) {
        linsys::push_error("connections::udp", err);
    }
    if (catch err = read_connections(allocator, ctx, Protocol.TCP6, inodes, &list)) {
        linsys::push_error("connections::tcp6", err);
    }
    if (catch err = read_connections(allocator, ctx, Protocol.UDP6, inodes, &list)) {
        linsys::push_error("connections::udp6", err);
    }

    Connection[] result = list.to_array(allocator);
    transferred = true;

    return result;
}

<*
 Free each element and the backing slice.
 @param allocator : `Allocator used to create the value.`
*>
fn void Connection[].free(self, Allocator allocator) => linsys::free_slice(self, allocator);

<*
 Release the fields owned by this Connection value.
 @param allocator : `Allocator used to create the value.`
*>
fn void Connection.free(self, Allocator allocator) => linsys::free_fields(self, allocator);

<*
 Read process start time.
 @param pid : `Process ID to inspect.`
 @return `Process start time in Unix seconds, or a fault.`
 @require pid > 0 : "pid must be positive"
*>
fn double? create_time(int pid) {
    ProcessId id = process_id(pid)!;
    ulong btime  = system::boot_time()!;
    ulong clk    = system::clktck();

    if (clk == 0) return linsys::PARSE_ERROR~;
    return (double)btime + (double)id.start_ticks / (double)clk;
}

fn String[]? parse_proc_stat_fields(Allocator allocator, String raw) @private => @pool() {
    sz lp = raw.index_of_char('(')!;
    sz rp = raw.rindex_of(")")!;

    if (lp >= rp || rp + 2 >= raw.len || raw[rp + 1] != ' ') {
        return linsys::PARSE_ERROR~;
    }

    String[] fields = linsys::split_whitespace(raw[rp + 2..]);
    if (fields.len < 1 || fields[0].len != 1) return linsys::PARSE_ERROR~;

    String[] output = mem::alloc::alloc_array(allocator, String, fields.len);
    output[:fields.len] = fields[:fields.len];
    return output;
}

fn CpuTimes? cpu_times_parse(String path) @private => @pool() {
    File file = file::open(path, "r")!;
    defer (void)file.close();

    String raw = linsys::read_file(file)!;
    return cpu_times_fields(parse_proc_stat_fields(tmem, raw)!);
}

fn CpuTimes? cpu_times_fields(String[] fields) @private {
    if (fields.len < 15) return linsys::PARSE_ERROR~;

    double clk = system::clktck();
    if (clk <= 0.0) return linsys::PARSE_ERROR~;

    return {
        .user = (double)fields[11].to_ulong()! / clk,
        .system = (double)fields[12].to_ulong()! / clk,
        .children_user = (double)fields[13].to_long()! / clk,
        .children_system = (double)fields[14].to_long()! / clk,
    };
}

fn String? read_context_stat(ProcContext ctx, Allocator allocator) @private {
    CFile stream = open_proc_stream(ctx, "stat")!;
    defer (void)libc::fclose(stream);

    return linsys::read_proc_stream(allocator, stream);
}

<*
 Capture a process identity for subsequent comparisons and identity-checked signaling.
 @param pid : `Positive process ID to inspect.`
 @return `ProcessId, or a fault.`
*>
fn ProcessId? process_id(int pid) => @pool() {
    ProcContext ctx = open_proc_context(pid)!;
    defer close_proc_context(ctx);

    return process_id_helper(ctx);
}

fn ProcessId? process_id_helper(ProcContext ctx) @private => @pool() {
    String raw      = read_context_stat(ctx, tmem)!;
    String[] fields = parse_proc_stat_fields(tmem, raw)!;

    if (fields.len < 20) return linsys::PARSE_ERROR~;
    return { .pid = ctx.pid, .start_ticks = fields[19].to_ulong()! };
}

fn bool same_process(ProcessId a, ProcessId b) @private {
    return a.pid == b.pid && a.start_ticks == b.start_ticks;
}

fn ProcContext? open_identity(ProcessId id) @private {
    ProcContext ctx = open_proc_context(id.pid)!;
    bool completed  = false;
    defer if (!completed) close_proc_context(ctx);

    ProcessId current = process_id_helper(ctx)!;
    if (!same_process(id, current)) return linsys::PROCESS_EXITED~;

    completed = true;
    return ctx;
}

<*
 Read accumulated process CPU times.
 @param pid : `Process ID to inspect.`
 @return `CpuTimes, or a fault.`
 @require pid > 0 : "pid must be positive"
*>
fn CpuTimes? cpu_times(int pid) => @pool() {
    ProcContext ctx = open_proc_context(pid)!;
    defer close_proc_context(ctx);

    String raw = read_context_stat(ctx, tmem)!;
    return cpu_times_fields(parse_proc_stat_fields(tmem, raw)!);
}

<*
 Read CPU times for one thread ID.
 @param pid : `Process ID to inspect.`
 @param tid : `Thread ID within the process.`
 @return `CpuTimes, or a fault.`
 @require pid > 0 : "pid must be positive"
 @require tid > 0 : "tid must be positive"
*>
fn CpuTimes? cpu_times_threads(int pid, int tid) => @pool() {
    ProcContext ctx = open_proc_context(pid)!;
    defer close_proc_context(ctx);

    return cpu_times_thread_helper(ctx, tid);
}

fn CpuTimes? cpu_times_thread_helper(ProcContext ctx, int tid) @private => @pool() {
    if (tid <= 0) return linsys::INVALID_ARGUMENT~;

    CFile stream = open_proc_stream(ctx, string::tformat("task/%d/stat", tid).zstr_tcopy())!;
    defer (void)libc::fclose(stream);

    String raw = linsys::read_proc_stream(tmem, stream)!;
    return cpu_times_fields(parse_proc_stat_fields(tmem, raw)!);
}

// Should I even keep this?

<*
 Capture the initial sample for repeated process measurements.
 @param pid : `Process ID to inspect.`
 @return `ProcessPoller, or a fault.`
 @require pid > 0 : "pid must be positive"
*>
fn ProcessPoller? poller(int pid) {
    return {
        .pid = pid,
        .last_snapshot = cpu_snapshot(pid)!,
    };
}

<*
 Compute utilization between two samples of the same process.
 @param first : `Earlier CPU snapshot.`
 @param last : `Later snapshot of the same process.`
 @return `CPU percentage or a fault. Returns zero when total time does not advance.`
*>
fn double? cpu_percent_between(CpuSnapshot first, CpuSnapshot last) {
    if (!same_process(first.id, last.id)) return linsys::PROCESS_EXITED~;
    if (last.total_time < first.total_time) return linsys::COUNTER_RESET~;
    if (last.total_time == first.total_time) return 0.0;

    ulong clk = system::clktck();
    if (clk == 0) return linsys::PARSE_ERROR~;

    double proc_delta = last.proc_time - first.proc_time;
    if (!math::is_finite(proc_delta) || proc_delta < 0.0) {
        return linsys::COUNTER_RESET~;
    }

    double total_delta = (double)(last.total_time - first.total_time) / (double)clk;

    return (proc_delta / total_delta) * 100.0;
}

<*
 Measure CPU use since the previous sample and update the baseline.
 @return `CPU usage as a percentage, or a fault.`
*>
fn double? ProcessPoller.cpu_percent(&self) {
    CpuSnapshot current = cpu_snapshot(self.pid)!;
    double? pct         = cpu_percent_between(self.last_snapshot, current);
    if (catch err = pct) {
        if (err == linsys::COUNTER_RESET) self.last_snapshot = current;
        return err~;
    }
    self.last_snapshot = current;

    return pct;
}

<*
 Divide resident memory by total system RAM and multiply by 100.
 @param pid : `Process ID to inspect.`
 @return `Resident memory as a percentage of system RAM, or a fault.`
*>
fn double? memory_percent(int pid) => @pool() {
    ProcContext ctx = open_proc_context(pid)!;
    defer close_proc_context(ctx);

    return memory_percent_helper(ctx);
}

fn double? memory_percent_helper(ProcContext ctx) @private => @pool() {
    CFile stream = open_proc_stream(ctx, "status")!;
    defer (void)libc::fclose(stream);

    String content = linsys::read_proc_stream(tmem, stream)!;
    foreach (line : content.tsplit("\n")) {
        if (!line.starts_with("VmRSS:")) continue;

        String[] fields = linsys::split_whitespace(line["VmRSS:".len..]);
        if (fields.len < 2 || fields[1] != "kB") return linsys::PARSE_ERROR~;

        ulong rss   = fields[0].to_ulong()!;
        ulong total = parse_proc_ulong("/proc/meminfo", "MemTotal")!;
        if (total == 0) return linsys::PARSE_ERROR~;

        return (double)rss / (double)total * 100.0;
    }

    return linsys::NOT_FOUND~;
}

<*
 Read cumulative process I/O counts and bytes.
 @param pid : `Process ID to inspect.`
 @return `IoCounters, or a fault.`
*>
fn IoCounters? io_counters(int pid) => @pool() {
    ProcContext ctx = open_proc_context(pid)!;
    defer close_proc_context(ctx);

    return io_counters_helper(ctx);
}

fn IoCounters? io_counters_helper(ProcContext ctx) @private => @pool() {
    CFile stream = open_proc_stream(ctx, "io")!;
    defer (void)libc::fclose(stream);

    return parse_io_counters(linsys::read_proc_stream(tmem, stream)!);
}

fn IoCounters? parse_io_counters(String content) @private => @pool() {
    IoCounters ioc   = { };
    bool found_read  = false;
    bool found_write = false;

    foreach (line : content.tsplit("\n")) {
        if (line.len == 0) continue;
        sz? colon = line.index_of_char(':');
        if (catch colon) return linsys::PARSE_ERROR~;

        String key   = line[:colon].trim();
        String value = line[colon + 1..].trim();

        switch (key) {
            case "rchar": ioc.read_chars = value.to_ulong()!;
            case "wchar": ioc.write_chars = value.to_ulong()!;
            case "syscr":
                ioc.read_count = value.to_ulong()!;
                found_read = true;
            case "syscw":
                ioc.write_count = value.to_ulong()!;
                found_write = true;
            case "read_bytes":            ioc.read_bytes = value.to_ulong()!;
            case "write_bytes":           ioc.write_bytes = value.to_ulong()!;
            case "cancelled_write_bytes": ioc.cancelled_write_bytes = value.to_ulong()!;
        }
    }

    if (!found_read || !found_write) return linsys::PARSE_ERROR~;
    return ioc;
}

<*
 Read current resident memory as a percentage of RAM.
 @return `Resident memory as a percentage of system RAM, or a fault.`
*>
fn double? ProcessPoller.memory_percent(&self) => @pool() {
    ProcContext ctx = open_identity(self.last_snapshot.id)!;
    defer close_proc_context(ctx);

    return memory_percent_helper(ctx);
}

<*
 Read current cumulative I/O counters.
 @return `IoCounters, or a fault.`
*>
fn IoCounters? ProcessPoller.io_counters(&self) => @pool() {
    ProcContext ctx = open_identity(self.last_snapshot.id)!;
    defer close_proc_context(ctx);

    return io_counters_helper(ctx);
}

<*
 Check whether the original process instance still exists.
 @return `True if the PID and start tick still match.`
*>
fn bool ProcessPoller.exists(&self) {
    ProcessId? id = process_id(self.pid);
    if (catch id) return false;
    return same_process(self.last_snapshot.id, id);
}

<*
 Capture a CPU baseline without sleeping.
 @param pid : `Process ID to inspect.`
 @return `CpuSnapshot, or a fault.`
 @require pid > 0 : "pid must be positive"
*>
fn CpuSnapshot? cpu_snapshot(int pid) => @pool() {
    ProcContext ctx = open_proc_context(pid)!;
    defer close_proc_context(ctx);

    String raw      = read_context_stat(ctx, tmem)!;
    String[] fields = parse_proc_stat_fields(tmem, raw)!;

    if (fields.len < 20) return linsys::PARSE_ERROR~;

    CpuTimes times = cpu_times_fields(fields)!;
    ulong total    = linsys::read_total_cpu_time()!;

    return {
        .proc_time = times.user + times.system,
        .total_time = total,
        .id = { .pid = pid, .start_ticks = fields[19].to_ulong()! },
    };
}

<*
 Compare a saved baseline with a fresh sample.
 @param first : `Earlier CPU snapshot.`
 @param pid : `Process ID to inspect.`
 @return `CPU percentage since the supplied snapshot, or a fault.`
 @require pid > 0 : "pid must be positive"
*>
fn double? cpu_percent_from(CpuSnapshot first, int pid) {
    return cpu_percent_between(first, cpu_snapshot(pid)!);
}

<*
 Block for the interval in seconds and measure CPU use. A nonpositive PID or an invalid
 interval returns INVALID_ARGUMENT.
 @param pid : `Process ID to inspect.`
 @param interval : `Finite nonnegative time to wait between samples, in seconds.`
 @return `CPU usage as a percentage, or a fault.`
*>
fn double? cpu_percent(int pid, double interval) {
    if (pid <= 0 || !math::is_finite(interval) || interval < 0.0
        || interval >= (double)long::max / 1000.0) return linsys::INVALID_ARGUMENT~;

    CpuSnapshot snap = cpu_snapshot(pid)!;
    thread::sleep_ms((long)(interval * 1000.0));
    return cpu_percent_from(snap, pid);
}

fn ulong? parse_proc_ulong(String path, String key) @private => @pool() {
    File file = file::open(path, "r")!;
    defer (void)file.close();

    while (try line = io::treadline(&file)) {
        sz? idx = line.index_of_char(':');
        if (catch idx) continue;
        if (line[:idx].trim() != key) continue;
        String[] fields = linsys::split_whitespace(line[idx + 1..].trim());
        if (fields.len == 0) return linsys::PARSE_ERROR~;
        return fields[0].to_ulong();
    }
    if (libc::ferror(file.file) != 0) return linsys::IO_ERROR~;
    return linsys::NOT_FOUND~;
}

<*
 Linux signal accepted by send_signal.
*>
constdef Signal : int {
    TERM = 15,
    KILL = 9,
    STOP = 19,
    CONT = 18,
    INT  = 2,
}

// Only individual processes with PID > 1 may be signaled.

<*
 Deliver a Signal to a numeric PID greater than 1. For identity-checked signaling
 use send_signal_id().
 @param pid : `Target process ID.`
 @param signal : `Signal to deliver.`
 @return `Success or a fault if the request fails.`
*>
fn void? send_signal(int pid, Signal signal) {
    if (pid <= 1) return linsys::INVALID_ARGUMENT~;
    if (posix::kill(pid, (CInt)signal) == 0) return;
    switch (libc::errno()) {
        case EPERM: return linsys::PERMISSION_DENIED~;
        case ESRCH: return linsys::NO_SUCH_PROCESS~;
        default:    return linsys::UNKNOWN~;
    }
}

extern fn CInt _pidfd_open(CInt pid) @private;
extern fn CInt _pidfd_signal(CInt fd, CInt signal) @private;

// Signal a previously observed process, never a recycled PID.
// On old kernels returns NOT_SUPPORTED.
<*
 Deliver a signal through a pidfd after verifying process identity. Requires kernel and
 header support for pidfd; never falls back to numeric PID signaling.
 @param id : `Previously captured process identity with PID greater than 1.`
 @param signal : `Signal to deliver.`
 @return `Success or a fault, including unsupported pidfd or a stale identity.`
*>
fn void? send_signal_id(ProcessId id, Signal signal) => @pool() {
    if (id.pid <= 1) return linsys::INVALID_ARGUMENT~;

    // A bind-mounted procfs can belong to a different PID namespace.
    // Never use a PID from that procfs for a syscall in the caller's namespace.
    String self = readlink_alloc(tmem, "/proc/self")!;
    if (self.to_int()! != posix::getpid()) return linsys::NOT_SUPPORTED~;

    CInt fd = _pidfd_open(id.pid);
    if (fd < 0) return linsys::errno_to_fault()~;
    defer (void)close(fd);

    ProcContext ctx = open_identity(id)!;
    defer close_proc_context(ctx);

    if (_pidfd_signal(fd, (CInt)signal) != 0) {
        return linsys::errno_to_fault()~;
    }
}

<*
 Send STOP.
 @param pid : `Target process ID.`
 @return `Success or a fault if the request fails.`
*>
fn void? suspend(int pid) => send_signal(pid, Signal.STOP);

<*
 Send CONT.
 @param pid : `Target process ID.`
 @return `Success or a fault if the request fails.`
*>
fn void? resume(int pid) => send_signal(pid, Signal.CONT);

<*
 Send KILL.
 @param pid : `Target process ID.`
 @return `Success or a fault if the request fails.`
*>
fn void? kill(int pid) => send_signal(pid, Signal.KILL);

<*
 Send TERM.
 @param pid : `Target process ID.`
 @return `Success or a fault if the request fails.`
*>
fn void? terminate(int pid) => send_signal(pid, Signal.TERM);

<*
 Send INT.
 @param pid : `Target process ID.`
 @return `Success or a fault if the request fails.`
*>
fn void? interrupt(int pid) => send_signal(pid, Signal.INT);

struct PidEntry {
    int pid;
    int ppid;
}

<*
 List direct children. Set recursive to true for descendants.
 @param allocator : `Allocator for the returned data.`
 @param pid : `Process ID to inspect.`
 @param recursive : `Include all descendants when true. Defaults to direct children only.`
 @return `Matching child process IDs in caller-allocated storage, or a fault.`
 @require pid > 0 : "pid must be positive"
*>
fn int[]? children(Allocator allocator, int pid, bool recursive = false) => @pool() {
    ProcContext target = open_proc_context(pid)!;
    defer close_proc_context(target);

    int[] pid_list = list_pids(tmem)!;

    List{PidEntry} entries;
    entries.init(tmem);

    foreach (p : pid_list) {
        @pool() {
            ProcContext? maybe_ctx = open_proc_context(p);
            if (catch maybe_ctx) {
                continue;
            }

            ProcContext ctx = maybe_ctx;
            defer close_proc_context(ctx);

            CFile? maybe_stream = open_proc_stream(ctx, "stat");
            if (catch maybe_stream) {
                continue;
            }

            CFile stream = maybe_stream;
            defer (void)libc::fclose(stream);

            String? maybe_stat = linsys::read_proc_stream(tmem, stream);
            if (catch maybe_stat) {
                continue;
            }

            String stat = maybe_stat;

            sz? end_comm = stat.rindex_of(")");
            if (catch end_comm) continue;

            if (end_comm + 2 > stat.len) continue;

            String[] fields = linsys::split_whitespace(stat[end_comm + 2..]);

            if (fields.len < 2) continue;

            if (try int ppid = fields[1].to_int()) {
                entries.push({ p, ppid });
            }
        };
    }

    List{int} result;
    result.init(allocator);
    defer result.free();

    List{int} queue;
    queue.init(tmem);
    queue.push(pid);
    HashSet{int} seen;
    seen.init(tmem);
    seen.add(pid);

    while (queue.len() > 0) {
        int current = queue.pop()!;

        foreach (e : entries) {
            if (e.ppid != current || !seen.add(e.pid)) continue;

            result.push(e.pid);
            if (recursive) queue.push(e.pid);
        }
    }

    // Verify the target is still present in its original proc directory.
    (void)process_id_helper(target)!;
    return result.to_array(allocator);
}

<*
 Look up the parent PID.
 @param pid : `Process ID to inspect.`
 @return `Parent process ID, or a fault.`
 @require pid > 0 : "pid must be positive"
*>
fn int? parent(int pid) => @pool() {
    ProcContext ctx = open_proc_context(pid)!;
    defer close_proc_context(ctx);
    String stat     = read_context_stat(ctx, tmem)!;
    String[] fields = parse_proc_stat_fields(tmem, stat)!;

    if (fields.len < 2) return linsys::PARSE_ERROR~;
    return fields[1].to_int();
}

<*
 Read the nice value.
 @param pid : `Process ID to inspect.`
 @return `Current nice, or a fault.`
 @require pid > 0 : "pid must be positive"
*>
fn int? nice_get(int pid) {
    if (pid <= 0) return linsys::INVALID_ARGUMENT~;
    libc::errno_set((Errno)0);
    CInt p    = libc::getpriority(libc::PRIO_PROCESS, pid);
    Errno err = libc::errno();
    if (err == (Errno)0) return (int)p;

    switch (err) {
        case ESRCH: return linsys::NICE_NO_SUCH_PROCESS~;
        case EPERM:
        case EACCES: return linsys::NICE_PERMISSION_DENIED~;
        default:     return linsys::NICE_INVALID~;
    }
}

<*
 Change the nice value.
 @param pid : `Target process ID.`
 @param value : `Requested nice value from -20 to 19.`
 @return `Success or a fault if the request fails.`
*>
fn void? nice_set(int pid, int value) {
    if (pid <= 0) return linsys::INVALID_ARGUMENT~;
    if (value < -20 || value > 19) return linsys::INVALID_ARGUMENT~;
    if (libc::setpriority(libc::PRIO_PROCESS, pid, value) != 0) {
        switch (libc::errno()) {
            case ESRCH: return linsys::NICE_NO_SUCH_PROCESS~;
            case EACCES:
            case EPERM: return linsys::NICE_PERMISSION_DENIED~;
            default:    return linsys::NICE_INVALID~;
        }
    }
}

struct CpuSet {
    ulong[16] bits;
}

extern fn CInt sched_setaffinity(CInt pid, usz cpusetsize, void* mask) @private;
extern fn CInt sched_getaffinity(CInt pid, usz cpusetsize, void* mask) @private;

fn fault affinity_fault() @private {
    switch (libc::errno()) {
        case ESRCH: return linsys::SCHED_NO_SUCH_PROCESS;
        case EPERM:
        case EACCES: return linsys::SCHED_PERMISSION_DENIED;
        default:     return linsys::SCHED_INVALID;
    }
}

fn CULong[]? affinity_mask(Allocator allocator, int pid) @private {
    if (pid <= 0) return linsys::INVALID_ARGUMENT~;

    usz bytes = 128;
    while (bytes <= 128 * 1024) {
        CULong[] mask = mem::alloc::alloc_array(allocator, CULong, (sz)(bytes / CULong::size));
        mask[:mask.len] = 0;

        if (sched_getaffinity(pid, bytes, mask.ptr) == 0) return mask;

        fault err  = affinity_fault();
        bool retry = libc::errno() == EINVAL;
        mem::alloc::free(allocator, mask);
        if (!retry) return err~;

        bytes *= 2;
    }

    return linsys::INVALID_LENGTH~;
}

<*
 List allowed CPU indices using a dynamically sized native CPU mask.
 @param allocator : `Allocator for the returned data.`
 @param pid : `Process ID to inspect.`
 @return `Allowed CPU indices in caller-allocated storage, or a fault.`
*>
fn int[]? cpu_affinity_get(Allocator allocator, int pid) => @pool() {
    CULong[] mask = affinity_mask(tmem, pid)!;
    List{int} cpus;
    cpus.init(allocator);
    defer cpus.free();

    const usz WORD_BITS = CULong::size * 8;
    for (usz i = 0; i < mask.len * WORD_BITS; i++) {
        if (mask[i / WORD_BITS] & ((CULong)1 << (i % WORD_BITS))) {
            cpus.push((int)i);
        }
    }

    return cpus.to_array(allocator);
}

<*
 Replace the allowed CPU set.
 @param pid : `Target process ID.`
 @param cpus : `Nonempty list of allowed logical CPU indices supported by the kernel mask.`
 @return `Success or a fault if the request fails.`
*>
fn void? cpu_affinity_set(int pid, int[] cpus) => @pool() {
    if (pid <= 0 || cpus.len == 0) return linsys::INVALID_ARGUMENT~;

    CULong[] mask = affinity_mask(tmem, pid)!;
    mask[:mask.len] = 0;

    const usz WORD_BITS = CULong::size * 8;
    foreach (cpu : cpus) {
        if (cpu < 0 || (usz)cpu >= mask.len * WORD_BITS) return linsys::SCHED_INVALID~;

        usz i = (usz)cpu;
        mask[i / WORD_BITS] |= (CULong)1 << (i % WORD_BITS);
    }

    if (sched_setaffinity(pid, mask.len * CULong::size, mask.ptr) != 0) {
        return affinity_fault()~;
    }
}

<*
 Read soft and hard resource limits.
 @param allocator : `Allocator for the returned data.`
 @param pid : `Process ID to inspect.`
 @return `RLimitEntry records owned by the caller, or a fault. Release with free(allocator).`
 @require pid > 0 : "pid must be positive"
*>
fn RLimitEntry[]? rlimits_get(Allocator allocator, int pid) => @pool() {
    ProcContext ctx = open_proc_context(pid)!;
    defer close_proc_context(ctx);

    CFile stream = open_proc_stream(ctx, "limits")!;
    defer (void)libc::fclose(stream);

    String? lines = linsys::read_proc_stream(tmem, stream);
    if (catch lines) return linsys::IO_ERROR~;

    List{RLimitEntry} entries;
    entries.init(allocator);
    defer entries.free();

    bool transferred = false;
    defer if (!transferred) foreach (item : entries) item.free(allocator);
    int i = 0;
    foreach (line : lines.tsplit("\n")) {
        if (i++ == 0 || line.trim().len == 0) continue;
        if (line.len < 65) {
            linsys::push_error("rlimitentry::line", linsys::PARSE_ERROR);
            continue;
        }
        String name     = line[0:25].trim();
        String soft_str = line[25:20].trim();
        String hard_str = line[45:20].trim();
        ulong soft      = 0;
        ulong hard      = 0;
        if (soft_str == "unlimited") {
            soft = ulong::max;
        } else {
            linsys::@try_field(soft, soft_str.to_ulong(), "limit::soft", 0);
        }
        if (hard_str == "unlimited") {
            hard = ulong::max;
        } else {
            linsys::@try_field(hard, hard_str.to_ulong(), "limit::hard", 0);
        }
        entries.push({ .name = name.copy(allocator), .limit = { .soft = soft, .hard = hard } });
    }
    RLimitEntry[] output = entries.to_array(allocator);
    transferred = true;
    return output;
}

<*
 Free each element and the backing slice.
 @param allocator : `Allocator used to create the value.`
*>
fn void RLimitEntry[].free(self, Allocator allocator) => linsys::free_slice(self, allocator);

<*
 Release the fields owned by this RLimitEntry value.
 @param allocator : `Allocator used to create the value.`
*>
fn void RLimitEntry.free(self, Allocator allocator) => linsys::free_fields(self, allocator);

<*
 Enumerate threads.
 @param allocator : `Allocator for the returned data.`
 @param pid : `Process ID to inspect.`
 @return `ThreadInfo records owned by the caller, or a fault. Release with free(allocator).`
 @require pid > 0 : "pid must be positive"
*>
fn ThreadInfo[]? threads(Allocator allocator, int pid) => @pool() {
    ProcContext ctx = open_proc_context(pid)!;
    defer close_proc_context(ctx);

    CInt fd = openat(ctx.dirfd, "task", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) return linsys::errno_to_fault()~;

    void* dir = fdopendir(fd);
    if (dir == null) {
        fault err = linsys::errno_to_fault();
        (void)close(fd);
        return err~;
    }
    defer (void)posix::closedir((DIRPtr)dir);

    List{ThreadInfo} ti;
    ti.init(allocator);
    defer ti.free();

    while (posix::Posix_dirent* entry = posix::readdir((DIRPtr)dir)) {
        String name = ((ZString)&entry.name).str_view();

        if (try int tid = name.to_int()) {
            CpuTimes? ct = cpu_times_thread_helper(ctx, tid);
            if (catch ct) continue;

            ti.push(
                {
                    .tid = tid,
                    .cpu_times = {
                        .user = ct.user,
                        .system = ct.system,
                        .children_user = ct.children_user,
                        .children_system = ct.children_system,
                    }
                }
            );
        }
    }

    return ti.to_array(allocator);
}

<*
 Free each element and the backing slice.
 @param allocator : `Allocator used to create the value.`
*>
fn void ThreadInfo[].free(self, Allocator allocator) => linsys::free_slice(self, allocator);

<*
 Release the fields owned by this ThreadInfo value.
 @param allocator : `Allocator used to create the value.`
*>
fn void ThreadInfo.free(self, Allocator allocator) => linsys::free_fields(self, allocator);

<*
 Collect visible process summaries.
 @param allocator : `Allocator for the returned data.`
 @return `Process records owned by the caller, or a fault. Release with free(allocator).`
*>
fn Process[]? all_processes(Allocator allocator) => @pool() {
    int[] pids = list_pids(tmem)!;
    List{Process} result;
    result.init(allocator);
    bool transferred = false;
    defer {
        if (!transferred) foreach (item : result) item.free(allocator);
        result.free();
    }

    foreach (pid : pids) {
        if (try Process p = proc(allocator, pid)) {
            result.push(p);
        }
    }
    Process[] output = result.to_array(allocator);
    transferred = true;
    return output;
}

<*
 Match process names exactly.
 @param allocator : `Allocator for the returned data.`
 @param name : `Exact process name to match.`
 @return `Process records owned by the caller, or a fault. Release with free(allocator).`
 @require name.len > 0 : "name must not be empty"
*>
fn Process[]? find_by_name(Allocator allocator, String name) => @pool() {
    int[] pids = list_pids(tmem)!;
    List{Process} result;
    result.init(allocator);
    bool transferred = false;
    defer {
        if (!transferred) foreach (item : result) item.free(allocator);
        result.free();
    }

    foreach (pid : pids) {
        if (try Process p = proc(allocator, pid)) {
            if (p.name == name) {
                result.push(p);
            } else {
                p.free(allocator);
            }
        }
    }
    Process[] output = result.to_array(allocator);
    transferred = true;
    return output;
}

struct Passwd {
    char* pw_name;
    char* pw_passwd;
    uint pw_uid;
    uint pw_gid;
    char* pw_gecos;
    char* pw_dir;
    char* pw_shell;
}

extern fn Passwd* getpwuid(uint uid);

<*
 Resolve the owner name.
 @param allocator : `Allocator for the returned data.`
 @param pid : `Process ID to inspect.`
 @return `Owner name in caller-allocated storage, or a fault.`
 @require pid > 0 : "pid must be positive"
*>
fn String? username(Allocator allocator, int pid) => @pool() {
    ProcContext ctx = open_proc_context(pid)!;
    defer close_proc_context(ctx);

    CFile stream = open_proc_stream(ctx, "status")!;
    defer (void)libc::fclose(stream);

    String content = linsys::read_proc_stream(tmem, stream)!;
    foreach (line : content.tsplit("\n")) {
        if (!line.starts_with("Uid:")) continue;
        String[] fields = linsys::split_whitespace(line["Uid:".len..]);
        if (fields.len == 0) return linsys::PARSE_ERROR~;

        uint uid     = fields[0].to_uint()!;
        usz capacity = 256;
        while (capacity <= 1024 * 1024) {
            char[] buf = mem::alloc::alloc_array(tmem, char, (sz)capacity);
            int result = _username(uid, buf.ptr, capacity);
            if (result == 0) return ((ZString)buf.ptr).str_view().copy(allocator);
            if (result == 1) return linsys::USER_NOT_FOUND~;
            if (result < 0) return linsys::errno_to_fault()~;
            capacity *= 2;
        }

        return linsys::INVALID_LENGTH~;
    }

    return linsys::NOT_FOUND~;
}

extern fn CInt _username(uint uid, char* buffer, usz capacity) @private;

<*
 Time interval expressed in seconds and nanoseconds.
*>
struct Timespec {
    long tv_sec;
    long tv_nsec;
}

struct Stat {
    ulong st_dev;
    ulong st_ino;
    ulong st_nlink;
    uint st_mode;
    uint st_uid;
    uint st_gid;
    int __pad0;
    ulong st_rdev;
    long st_size;
    long st_blksize;
    long st_blocks;
    Timespec st_atim;
    Timespec st_mtim;
    Timespec st_ctim;
    long[3] __glibc_reserved;
}

extern fn CInt _tty_matches(CInt dirfd, ZString path, uint tty) @private;

fn String? terminal_helper(Allocator allocator, ProcContext ctx) @private => @pool() {
    String content  = read_context_stat(ctx, tmem)!;
    String[] fields = parse_proc_stat_fields(tmem, content)!;

    if (fields.len <= 4) return linsys::PARSE_ERROR~;

    int tty_nr = fields[4].to_int()!;
    if (tty_nr == 0) return linsys::NO_TERMINAL~;

    // Resolve the target's /dev, not the caller's mount namespace.
    String root = string::tformat("/proc/self/fd/%d/root", ctx.dirfd);

    foreach (dir : (String[*]) { "/dev/pts", "/dev" }) {
        String base    = string::tformat("%s%s", root, dir);
        PathList? list = io::path::ls(tmem, (Path)base);
        if (catch list) continue;

        foreach (entry : list) {
            String name = entry.file_tbasename()!;
            if (dir == "/dev" && !name.starts_with("tty")) continue;

            String device = string::tformat("%s/%s", dir, name);
            ZString path  = string::tformat("root%s", device).zstr_tcopy();

            if (_tty_matches(ctx.dirfd, path, (uint)tty_nr) == 1) {
                return device.copy(allocator);
            }
        }
    }

    return linsys::TERMINAL_NOT_FOUND~;
}

<*
 Look up the controlling terminal.
 @param allocator : `Allocator for the returned data.`
 @param pid : `Process ID to inspect.`
 @return `Terminal path in caller-allocated storage, or a fault.`
 @require pid > 0 : "pid must be positive"
*>
fn String? terminal(Allocator allocator, int pid) => @pool() {
    ProcContext ctx = open_proc_context(pid)!;
    defer close_proc_context(ctx);

    return terminal_helper(allocator, ctx);
}

<*
 Detailed process memory sizes in bytes.
*>
struct MemoryFullInfo {
    ulong rss; // Resident memory in bytes
    ulong vms; // Virtual memory size in bytes
    ulong shared; // Approximate shared resident memory in bytes
    ulong text; // Executable text size in bytes
    ulong lib; // Unused; always zero
    ulong data; // Data + stack in bytes
    ulong dirty; // Unused; always zero
    ulong uss; // Unique set size in bytes
    ulong pss; // Proportional set size in bytes
    ulong swap; // Swap usage in bytes
}


fn String? read_vms_file(Allocator allocator, int pid) @private => @pool() {
    String path = string::tformat("/proc/%d/statm", pid);
    File file   = file::open(path, "r")!;
    defer (void)file.close();

    String content = linsys::read_file(file)!;
    return content.trim().copy(allocator);
}

fn void? read_statm(MemoryFullInfo* mfi, ProcContext ctx) @private => @pool() {
    CFile stream = open_proc_stream(ctx, "statm")!;
    defer (void)libc::fclose(stream);

    String statm    = linsys::read_proc_stream(tmem, stream)!;
    String[] fields = linsys::split_whitespace(statm.trim());

    if (fields.len < 7) return linsys::PARSE_ERROR~;

    ulong page_size = system::get_page_size()!;

    linsys::@try_field(mfi.vms, pages_to_bytes(fields[0], page_size), "memory_full_info::Vms", 0);
    linsys::@try_field(mfi.rss, pages_to_bytes(fields[1], page_size), "memory_full_info::Rss", 0);
    linsys::@try_field(
        mfi.shared,
        pages_to_bytes(fields[2], page_size),
        "memory_full_info::Shared",
        0
    );
    linsys::@try_field(mfi.text, pages_to_bytes(fields[3], page_size), "memory_full_info::Text", 0);
    linsys::@try_field(mfi.data, pages_to_bytes(fields[5], page_size), "memory_full_info::Data", 0);
}

fn ulong? kib_to_bytes(String value) @private {
    ulong kib = value.to_ulong()!;

    if (kib > ulong::max / 1024) {
        return linsys::PARSE_ERROR~;
    }

    return kib * 1024;
}

fn ulong? pages_to_bytes(String value, ulong page_size) @private {
    ulong pages = value.to_ulong()!;

    if (page_size == 0 || pages > ulong::max / page_size) {
        return linsys::PARSE_ERROR~;
    }

    return pages * page_size;
}

fn void? parse_smaps_memory(MemoryFullInfo* mfi, String content) @private => @pool() {
    foreach (line : content.tsplit("\n")) {
        sz? idx = line.index_of_char(':');
        if (catch idx) continue;
        if (idx == -1) continue;

        String key   = line[:idx].trim();
        String value = line[idx + 1..].trim();

        switch (key) {
            case "Private_Clean":
                linsys::@try_field_append(mfi.uss, kib_to_bytes(value.strip_suffix("kB")
                    .trim()), "memory_full_info::UssPrivateClean", 0);

            case "Private_Dirty":
                linsys::@try_field_append(mfi.uss, kib_to_bytes(value.strip_suffix("kB")
                    .trim()), "memory_full_info::UssPrivateDirty", 0);

            case "Pss":
                linsys::@try_field_append(mfi.pss, kib_to_bytes(value.strip_suffix("kB")
                    .trim()), "memory_full_info::Pss", 0);

            case "Swap":
                linsys::@try_field_append(mfi.swap, kib_to_bytes(value.strip_suffix("kB")
                    .trim()), "memory_full_info::Swap", 0);

            default:
                continue;
        }
    }
}

<*
 Read detailed memory accounting.
 @param pid : `Process ID to inspect.`
 @return `MemoryFullInfo, or a fault.`
 @require pid > 0 : "pid must be positive"
*>
fn MemoryFullInfo? memory_full_info(int pid) => @pool() {
    ProcContext ctx = open_proc_context(pid)!;
    defer close_proc_context(ctx);

    MemoryFullInfo mfi = { };

    read_statm(&mfi, ctx)!;

    CFile? stream = open_proc_stream(ctx, "smaps_rollup");

    if (catch stream) {
        stream = open_proc_stream(ctx, "smaps")!;
    }

    defer (void)libc::fclose(stream);

    String content = linsys::read_proc_stream(tmem, stream)!;

    parse_smaps_memory(&mfi, content)!;

    return mfi;
}

<*
 Cumulative minor and major page fault counts.
*>
struct PageFault {
    ulong minor;
    ulong major;
}

<*
 Read page fault counts.
 @param pid : `Process ID to inspect.`
 @return `PageFault, or a fault.`
 @require pid > 0 : "pid must be positive"
*>
fn PageFault? page_fault(int pid) => @pool() {
    ProcContext ctx = open_proc_context(pid)!;
    defer close_proc_context(ctx);

    CFile stream = open_proc_stream(ctx, "stat")!;
    defer (void)libc::fclose(stream);

    String content  = linsys::read_proc_stream(tmem, stream)!;
    String[] fields = parse_proc_stat_fields(tmem, content)!;

    if (fields.len <= 9) return linsys::PARSE_ERROR~;

    PageFault pf = { };
    linsys::@try_field(pf.minor, fields[7].to_ulong(), "page_fault::minor", 0);
    linsys::@try_field(pf.major, fields[9].to_ulong(), "page_fault::major", 0);

    return pf;
}

<*
 Voluntary and involuntary context switch counts.
*>
struct CtxSwitches {
    ulong voluntary;
    ulong involuntary;
}

<*
 Read context switch counts.
 @param pid : `Process ID to inspect.`
 @return `CtxSwitches, or a fault.`
 @require pid > 0 : "pid must be positive"
*>
fn CtxSwitches? ctx_switches(int pid) => @pool() {
    ProcContext ctx = open_proc_context(pid)!;
    defer close_proc_context(ctx);

    CFile stream = open_proc_stream(ctx, "status")!;
    defer (void)libc::fclose(stream);

    String content       = linsys::read_proc_stream(tmem, stream)!;
    CtxSwitches switches = { };

    foreach (line : content.tsplit("\n")) {
        sz? idx = line.index_of_char(':');
        if (catch idx) continue;

        String key   = line[:idx].trim();
        String value = line[idx + 1..].trim();

        switch (key) {
            case "voluntary_ctxt_switches":
                linsys::@try_field_append(
                    switches.voluntary,
                    value.to_ulong(),
                    "ctx_switches::voluntary",
                    0
                );

            case "nonvoluntary_ctxt_switches":
                linsys::@try_field_append(
                    switches.involuntary,
                    value.to_ulong(),
                    "ctx_switches::involuntary",
                    0
                );
        }
    }

    return switches;
}

<*
 Controllers, path and name of a process cgroup.
*>
struct ProcessCgroup {
    String controllers;
    String path;
    String name;
    int hierarchy;
}

<*
 Read the unified cgroup v2 entry if present, otherwise the first valid v1 membership.
 Release its allocated strings with the same allocator.
 @param allocator : `Allocator for the returned data.`
 @param pid : `Process ID to inspect.`
 @return `Cgroup entry with caller-owned strings, or a fault.`
 @require pid > 0 : "pid must be positive"
*>
fn ProcessCgroup? cgroup(Allocator allocator, int pid) => @pool() {
    ProcessCgroup[] groups = cgroups(tmem, pid)!;
    if (groups.len == 0) return linsys::NOT_FOUND~;

    ProcessCgroup group = groups[0];
    foreach (entry : groups) {
        if (entry.hierarchy == 0) {
            group = entry;
            break;
        }
    }

    return {
        .controllers = group.controllers.copy(allocator),
        .path = group.path.copy(allocator),
        .name = group.name.copy(allocator),
        .hierarchy = group.hierarchy,
    };
}

<*
 List all cgroup memberships reported for a process.
 @param allocator : `Allocator for the returned data.`
 @param pid : `Positive process ID to inspect.`
 @return `Caller-owned cgroup memberships, or a fault. Release with free(allocator).`
*>
fn ProcessCgroup[]? cgroups(Allocator allocator, int pid) => @pool() {
    ProcContext ctx = open_proc_context(pid)!;
    defer close_proc_context(ctx);

    CFile stream = open_proc_stream(ctx, "cgroup")!;
    defer (void)libc::fclose(stream);

    return parse_cgroups(allocator, linsys::read_proc_stream(tmem, stream)!);
}

fn ProcessCgroup[]? parse_cgroups(Allocator allocator, String content) @private => @pool() {
    List{ProcessCgroup} groups;
    groups.init(allocator);
    bool transferred = false;
    defer {
        if (!transferred) foreach (group : groups) group.free(allocator);
        groups.free();
    }

    foreach (line : content.tsplit("\n")) {
        if (line.len == 0) continue;

        sz first    = line.index_of_char(':')!;
        String rest = line[first + 1..];
        sz second   = rest.index_of_char(':')!;

        int hierarchy      = line[:first].to_int()!;
        String controllers = rest[:second];
        String path        = rest[second + 1..];
        if (!path.starts_with("/")) return linsys::PARSE_ERROR~;

        String name = path;
        if (try sz slash = path.rindex_of_char('/')) {
            if (slash + 1 < path.len) name = path[slash + 1..];
        }

        groups.push(
            {
                .controllers = controllers.copy(allocator),
                .path = path.copy(allocator),
                .name = name.copy(allocator),
                .hierarchy = hierarchy,
            }
        );
    }

    ProcessCgroup[] result = groups.to_array(allocator);
    transferred = true;
    return result;
}

<*
 Release the fields owned by this ProcessCgroup value.
 @param allocator : `Allocator used to create the value.`
*>
fn void ProcessCgroup.free(self, Allocator allocator) => linsys::free_fields(self, allocator);

<*
 Free each element and the backing slice.
 @param allocator : `Allocator used to create the value.`
*>
fn void ProcessCgroup[].free(self, Allocator allocator) => linsys::free_slice(self, allocator);

<*
 Namespace type and inode number identifying a namespace instance.
*>
struct Namespace {
    NamespaceType type;
    ulong inode;
}

<*
 Linux namespace to query for a process.
*>
enum NamespaceType {
    PID,
    MOUNT,
    NET,
    IPC,
    UTS,
    USER,
    CGROUP,
    TIME,
}

fn Namespace? namespace_helper(ProcContext ctx, NamespaceType type) @private => @pool() {
    String name;

    switch (type) {
        case NamespaceType.PID:    name = "pid";
        case NamespaceType.MOUNT:  name = "mnt";
        case NamespaceType.NET:    name = "net";
        case NamespaceType.IPC:    name = "ipc";
        case NamespaceType.UTS:    name = "uts";
        case NamespaceType.USER:   name = "user";
        case NamespaceType.CGROUP: name = "cgroup";
        case NamespaceType.TIME:   name = "time";
    }

    String path   = string::tformat("ns/%s", name);
    String target = readlinkat_alloc(tmem, ctx.dirfd, path.zstr_tcopy())!;

    sz? start = target.index_of_char('[');
    sz? end   = target.index_of_char(']');
    if (catch start) return linsys::PARSE_ERROR~;
    if (catch end) return linsys::PARSE_ERROR~;
    if (end <= start + 1) return linsys::PARSE_ERROR~;

    ulong inode = target[start + 1..end - 1].to_ulong()!;

    return { .type = type, .inode = inode };
}

<*
 Look up one NamespaceType.
 @param allocator : `Unused by this query.`
 @param pid : `Process ID to inspect.`
 @param type : `Namespace to inspect.`
 @return `Namespace, or a fault.`
*>
fn Namespace? namespace(Allocator allocator, int pid, NamespaceType type) => @pool() {
    ProcContext ctx = open_proc_context(pid)!;
    defer close_proc_context(ctx);

    return namespace_helper(ctx, type);
}

<*
 Enumerate process namespaces.
 @param allocator : `Allocator for the returned data.`
 @param pid : `Process ID to inspect.`
 @return `Namespace records in caller-allocated storage, or a fault.`
*>
fn Namespace[]? namespaces(Allocator allocator, int pid) => @pool() {
    ProcContext ctx = open_proc_context(pid)!;
    defer close_proc_context(ctx);

    List{Namespace} result;
    result.init(allocator);
    defer result.free();

    NamespaceType[] types = {
        NamespaceType.PID,
        NamespaceType.MOUNT,
        NamespaceType.NET,
        NamespaceType.IPC,
        NamespaceType.UTS,
        NamespaceType.USER,
        NamespaceType.CGROUP,
        NamespaceType.TIME,
    };

    foreach (type : types) {
        Namespace? ns = namespace_helper(ctx, type);
        if (catch ns) continue;

        result.push(ns);
    }

    return result.to_array(allocator);
}

<*
 Current scheduling policy and priority of a process.
*>
struct SchedulingInfo {
    SchedulingPolicy policy;
    int priority;
    bool reset_on_fork;
}

<*
 Linux scheduling policy used to interpret priority values.
*>
constdef SchedulingPolicy : CInt {
    OTHER    = 0,
    FIFO     = 1,
    RR       = 2,
    BATCH    = 3,
    IDLE     = 5,
    DEADLINE = 6,
}

struct SchedParam {
    int sched_priority;
}

extern fn int sched_getscheduler(int pid);
extern fn int sched_setscheduler(int pid, int policy, SchedParam* param);
extern fn int sched_getparam(int pid, SchedParam* param);
extern fn int sched_setparam(int pid, SchedParam* param);

extern fn int sched_get_priority_max(int policy);
extern fn int sched_get_priority_min(int policy);
extern fn CInt _rr_interval(int pid, Timespec* interval) @private;

<*
 Read scheduling policy and priority.
 @param pid : `Process ID to inspect.`
 @return `SchedulingInfo, or a fault.`
*>
fn SchedulingInfo? scheduling(int pid) => @pool() {
    if (pid <= 0) return linsys::INVALID_ARGUMENT~;
    int policy = sched_getscheduler(pid);
    if (policy < 0) return linsys::errno_to_fault()~;

    SchedParam param;
    if (sched_getparam(pid, &param) != 0) return linsys::errno_to_fault()~;

    SchedulingInfo result;
    result.reset_on_fork = (policy & 0x40000000) != 0;
    result.policy = (SchedulingPolicy)(policy & ~0x40000000);
    result.priority = param.sched_priority;

    return result;
}

<*
 Change scheduling policy and priority.
 @param pid : `Target process ID.`
 @param policy : `Linux scheduling policy.`
 @param priority : `Priority valid for the scheduling policy.`
 @return `Success or a fault if the request fails.`
*>
fn void? set_scheduling(int pid, SchedulingPolicy policy, int priority) => @pool() {
    if (pid <= 0) return linsys::INVALID_ARGUMENT~;
    PriorityRange range = priority_range(policy)!;

    if (priority < range.min || priority > range.max) return linsys::INVALID_ARGUMENT~;

    SchedParam param;
    param.sched_priority = priority;

    if (sched_setscheduler(pid, (int)policy, &param) != 0) {
        return linsys::errno_to_fault()~;
    }
}

<*
 Minimum and maximum priority supported by a scheduling policy.
*>
struct PriorityRange {
    int min;
    int max;
}

<*
 Look up the priority bounds for a policy.
 @param policy : `Linux scheduling policy.`
 @return `PriorityRange, or a fault.`
*>
fn PriorityRange? priority_range(SchedulingPolicy policy) => @pool() {
    int min = sched_get_priority_min((int)policy);
    if (min < 0) return linsys::errno_to_fault()~;

    int max = sched_get_priority_max((int)policy);
    if (max < 0) return linsys::errno_to_fault()~;

    PriorityRange result;
    result.min = min;
    result.max = max;

    return result;
}

<*
 Change scheduling priority.
 @param pid : `Target process ID.`
 @param priority : `Priority valid for the scheduling policy.`
 @return `Success or a fault if the request fails.`
*>
fn void? set_priority(int pid, int priority) => @pool() {
    if (pid <= 0) return linsys::INVALID_ARGUMENT~;
    SchedParam param;
    param.sched_priority = priority;

    if (sched_setparam(pid, &param) != 0) return linsys::errno_to_fault()~;
}

<*
 Read the round-robin time slice.
 @param pid : `Process ID to inspect.`
 @return `Timespec, or a fault.`
*>
fn Timespec? rr_interval(int pid) => @pool() {
    if (pid <= 0) return linsys::INVALID_ARGUMENT~;
    Timespec interval;

    if (_rr_interval(pid, &interval) != 0) return linsys::errno_to_fault()~;

    return interval;
}

<*
 CPU runtime and run queue wait time in nanoseconds, plus the number of time slices.
*>
struct SchedStat {
    ulong run_time_ns;
    ulong runqueue_wait_ns;
    ulong timeslices;
}

<*
 Read scheduler accounting data.
 @param pid : `Process ID to inspect.`
 @return `SchedStat, or a fault.`
*>
fn SchedStat? sched_stat(int pid) => @pool() {
    ProcContext ctx = open_proc_context(pid)!;
    defer close_proc_context(ctx);

    CFile stream = open_proc_stream(ctx, "schedstat")!;
    defer (void)libc::fclose(stream);

    String content  = linsys::read_proc_stream(tmem, stream)!;
    String[] fields = linsys::split_whitespace(content.trim());

    if (fields.len < 3) return linsys::PARSE_ERROR~;

    SchedStat result = { };

    linsys::@try_field(result.run_time_ns, fields[0].to_ulong(), "sched_stat::run_time_ns", 0);

    linsys::@try_field(
        result.runqueue_wait_ns,
        fields[1].to_ulong(),
        "sched_stat::runqueue_wait_ns",
        0
    );

    linsys::@try_field(result.timeslices, fields[2].to_ulong(), "sched_stat::timeslices", 0);

    return result;
}

// tests
fn void test_threads() @test {
    linsys::@tracker(; Allocator alloc) {
        ThreadInfo[]? s = process::threads(alloc, posix::getpid());
        if (catch s) return;
        s.free(alloc);
    };
}

fn void test_info() @test {
    linsys::@tracker(; Allocator alloc) {
        ProcessInfo? pi = process::info(alloc, posix::getpid());
        if (catch pi) return;
        pi.free(alloc);
    };
}

fn void test_proc() @test {
    linsys::@tracker(; Allocator alloc) {
        Process? pi = process::proc(alloc, posix::getpid());
        if (catch pi) return;
        pi.free(alloc);
    };
}

fn void test_read_cmdline() @test {
    linsys::@tracker(; Allocator alloc) {
        String? s = process::read_cmdline(alloc, posix::getpid());
        if (catch s) return;
        mem::alloc::free(alloc, s);
    };
}

fn void test_read_exe() @test {
    linsys::@tracker(; Allocator alloc) {
        String? s = process::read_exe(alloc, posix::getpid());
        if (catch s) return;
        mem::alloc::free(alloc, s);
    };
}

fn void test_list_pids() @test {
    linsys::@tracker(; Allocator alloc) {
        int[]? s = process::list_pids(alloc);
        if (catch s) return;
        mem::alloc::free(alloc, s);
    };
}

fn void test_cwd() @test {
    linsys::@tracker(; Allocator alloc) {
        String? s = process::cwd(alloc, posix::getpid());
        if (catch s) return;
        mem::alloc::free(alloc, s);
    };
}

fn void test_fds() @test {
    linsys::@tracker(; Allocator alloc) {
        int[]? s = process::fds(alloc, posix::getpid());
        if (catch s) return;
        mem::alloc::free(alloc, s);
    };
}


fn void test_all_processes() @test {
    linsys::@tracker(; Allocator alloc) {
        Process[]? procs = process::all_processes(alloc);
        if (catch procs) return;
        procs.free(alloc);
    };
}

fn void test_process_poller_cpu_percent() @test {
    @assert_leak() {
        ProcessPoller poller = process::poller(posix::getpid())!!;
        double? pct          = poller.cpu_percent();
        if (catch pct) return;
    };
}

fn void test_process_poller_memory_percent() @test {
    @assert_leak() {
        ProcessPoller poller = process::poller(posix::getpid())!!;
        double? pct          = poller.memory_percent();
        if (catch pct) return;
    };
}

fn void test_process_poller_io_counters() @test {
    @assert_leak() {
        ProcessPoller poller = process::poller(posix::getpid())!!;
        IoCounters? io       = poller.io_counters();
        if (catch io) return;
    };
}

fn void test_process_poller_exists() @test {
    @assert_leak() {
        ProcessPoller poller = process::poller(posix::getpid())!!;
        assert(poller.exists(), "current pid should always exist");
    };
}

fn void test_env_var() @test {
    linsys::@tracker(; Allocator alloc) {
        EnvVar[]? vars = process::environ(alloc, 1);
        if (catch vars) return;
        vars.free(alloc);
    };
}

fn void test_memory_map() @test {
    linsys::@tracker(; Allocator alloc) {
        MemoryMap[]? mmaps = process::maps(alloc, 1);
        if (catch mmaps) return;
        mmaps.free(alloc);
    };
}

fn void test_open_file() @test {
    linsys::@tracker(; Allocator alloc) {
        OpenFile[]? files = process::open_files(alloc, posix::getpid());
        if (catch files) return;
        files.free(alloc);
    };
}

fn void test_rlimit_entry() @test {
    linsys::@tracker(; Allocator alloc) {
        RLimitEntry[]? limits = process::rlimits_get(alloc, 1);
        if (catch limits) return;
        limits.free(alloc);
    };
}

fn void test_process_fd_paths_leaks() @test {
    linsys::@tracker(; Allocator alloc) {
        String[]? result = process::fd_paths(alloc, (int)posix::getpid());
        if (catch result) {
            io::printn("fd_paths failed");
            return;
        }

        foreach (path : result) {
            mem::alloc::free(alloc, path);
        }
        mem::alloc::free(alloc, result);
    };
}

fn void test_process_memory_full_info() @test {
    MemoryFullInfo? mfi = process::memory_full_info((int)posix::getpid());

    if (catch mfi) {
        assert(false, "memory_full_info failed");
    }

    assert(mfi.vms >= mfi.rss, "RSS exceeds VMS");
    assert(mfi.rss > 0, "RSS is zero");
    assert(mfi.pss <= mfi.rss, "PSS exceeds RSS");
    assert(mfi.uss <= mfi.rss, "USS exceeds RSS");
}


fn void test_process_io_parser() @test {
    IoCounters v = parse_io_counters(
        "rchar: 8192\nwchar: 4096\nsyscr: 2\nsyscw: 3\nread_bytes: 4096\n"
            "write_bytes: 2048\ncancelled_write_bytes: 1024\n"
    )!!;
    assert(v.read_count == 2 && v.write_count == 3);
    assert(v.read_chars == 8192 && v.write_chars == 4096);
    assert(v.read_bytes == 4096 && v.write_bytes == 2048);
    assert(v.cancelled_write_bytes == 1024);
}

fn void test_process_snapshot_identity() @test {
    CpuSnapshot a = { .proc_time = 1.0, .total_time = 100, .id = { 10, 100 } };
    CpuSnapshot b = { .proc_time = 2.0, .total_time = 200, .id = { 10, 200 } };
    if (catch err = cpu_percent_between(a, b)) {
        assert(err == linsys::PROCESS_EXITED);
    } else {
        assert(false);
    }

    b.id = a.id;
    assert(cpu_percent_between(a, b)!! == (double)system::clktck());
}

fn void test_process_cgroups_parser() @test {
    linsys::@tracker(; Allocator alloc) {
        ProcessCgroup[] groups = parse_cgroups(alloc, "4:cpu,cpuacct:/demo\n0::/a:b\n")!!;
        defer groups.free(alloc);

        assert(groups.len == 2);
        assert(groups[0].hierarchy == 4 && groups[0].controllers == "cpu,cpuacct");
        assert(groups[1].hierarchy == 0 && groups[1].path == "/a:b");
    };
}


fn void test_process_affinity_get() @test {
    linsys::@tracker(; Allocator alloc) {
        int[] cpus = cpu_affinity_get(alloc, posix::getpid())!!;
        defer mem::alloc::free(alloc, cpus);
        assert(cpus.len > 0);
        foreach (cpu : cpus) assert(cpu >= 0);
    };
}

fn void test_process_signal_identity_rejects_wrong_start() @test {
    ProcessId id = process_id(posix::getpid())!!;
    id.start_ticks++;
    // Invalid identity must be rejected before any signal is delivered.
    if (catch err = open_identity(id)) {
        assert(err == linsys::PROCESS_EXITED);
    } else {
        assert(false);
    }
}

fn void test_process_cpu_percent_invalid_arguments() @test {
    if (catch err = cpu_percent(0, 0.0)) {
        assert(err == linsys::INVALID_ARGUMENT);
    } else {
        assert(false);
    }
    if (catch err = cpu_percent(posix::getpid(), -1.0)) {
        assert(err == linsys::INVALID_ARGUMENT);
    } else {
        assert(false);
    }
}
