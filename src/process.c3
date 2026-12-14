module linsys::process;
import linsys @public;
import std::io;
import std::io::file;
import libc;
import std::core::string;
import std::collections::list;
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
*>
struct ProcessInfo {
    Process process;
    String exe_path;
    String cmdline;
    String terminal;
    int uid;
    int gid;
    int threads;
    ulong vm_size;
    ulong vm_rss;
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
 Cumulative process I/O operations and byte counts.
*>
struct IoCounters {
    ulong read_count;
    ulong write_count;
    ulong read_bytes;
    ulong write_bytes;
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
 Process CPU time and system clock ticks sampled together for utilization calculations.
*>
struct CpuSnapshot {
    double proc_time;
    ulong total_time;
}

<*
 Process ID and baseline updated by each successful CPU percentage query.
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
    Process p = { .pid = pid };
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
                    linsys::@try_field(proc.uid, values[0].to_int(), "processinfo::uid", 0);
                }

            case "Gid":
                String[] values = linsys::split_whitespace(data);
                if (values.len > 0) {
                    linsys::@try_field(proc.gid, values[0].to_int(), "processinfo::gid", 0);
                }

            case "Pid":
                linsys::@try_field(p.pid, data.to_int(), "processinfo::pid", 0);

            case "PPid":
                linsys::@try_field(p.ppid, data.to_int(), "processinfo::ppid", 0);

            case "Name":
                if (p.name.len > 0) mem::alloc::free(allocator, p.name);
                p.name = data.copy(allocator);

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
        default: return ProcState.UNKNOWN;
    }
}

fn Process? proc_helper(Allocator allocator, ProcContext ctx) @private => @pool() {
    Process p      = { };
    bool completed = false;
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
                linsys::@try_field(p.pid, data.to_int(), "process::pid", 0);

            case "PPid":
                linsys::@try_field(p.ppid, data.to_int(), "process::ppid", 0);

            case "Name":
                if (p.name.len > 0) mem::alloc::free(allocator, p.name);
                p.name = data.copy(allocator);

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
        (void)close(fd);
        return linsys::errno_to_fault()~;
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
    char[4096] buf;

    sz n = readlinkat(ctx.dirfd, "exe", &buf, 4096);
    if (n < 0) return linsys::errno_to_fault()~;
    if (n >= 4096) return linsys::IO_ERROR~;

    return ((String)buf[:(usz)n]).copy(allocator);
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
    return os::native_file_or_dir_exists(path);
}

<*
 Resolve the working directory.
 @param allocator : `Allocator for the returned data.`
 @param pid : `Process ID to inspect.`
 @return `Working directory path in caller-allocated storage, or a fault.`
 @require pid > 0 : "pid must be positive"
*>
fn String? cwd(Allocator allocator, int pid) {
    String path    = string::tformat("/proc/%d/cwd", pid);
    String? result = readlink_alloc(allocator, path.zstr_tcopy());
    if (catch result) {
        switch (libc::errno()) {
            case EACCES:
            case EPERM: return linsys::PERMISSION_DENIED~;
            case ENOENT: return linsys::PROCESS_EXITED~;
            default: return linsys::IO_ERROR~;
        }
    }
    return result;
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
    List{String} fds;
    fds.init(allocator);
    bool transferred = false;
    defer {
        if (!transferred) foreach (item : fds) mem::alloc::free(allocator, item);
        fds.free();
    }

    String proc_fd = string::tformat("/proc/%d/fd", pid);
    Path path      = path::new(tmem, proc_fd)!;
    PathList list  = io::path::ls(tmem, path)!;

    foreach (l : list) {
        String full = string::tformat("%s/%s", proc_fd, l.file_tbasename()!);
        if (try String target = readlink_alloc(allocator, full.zstr_tcopy())) {
            fds.push(target);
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
            entry.pathname = string::tjoin(split[5..], " ").trim().copy(allocator);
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
        case 0: access = "r";
        case 1: access = "w";
        case 2: access = "rw";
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

        sz n = readlinkat(dirfd, path, buf, (ulong)capacity);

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
        case TCP: filename = "net/tcp";
        case UDP: filename = "net/udp";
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

        Connection entry = {
            .local_port = (int)local_port,
            .remote_port = (int)remote_port,
            .state = linsys::tcp_state(raw[3]),
            .protocol = proto,
        };

        bool transferred = false;



        {
            defer if (!transferred) entry.free(allocator);

            if (is_v6) {
                entry.local_addr = linsys::ip_to_string_v6(
                    allocator,
                    linsys::parse_addr6(raw[1][:colon_l])
                );

                entry.remote_addr = linsys::ip_to_string_v6(
                    allocator,
                    linsys::parse_addr6(raw[2][:colon_r])
                );
            } else {
                entry.local_addr = linsys::ip_to_string(
                    allocator,
                    linsys::parse_addr(raw[1][:colon_l])
                );

                entry.remote_addr = linsys::ip_to_string(
                    allocator,
                    linsys::parse_addr(raw[2][:colon_r])
                );
            }

            out.push(entry);
            transferred = true;
        }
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
fn double? create_time(int pid) => @pool() {
    String p  = string::tformat("/proc/%d/stat", pid);
    File file = file::open(p, "r")!;
    defer (void)file.close();

    String raw      = linsys::read_file(file)!;
    String[] fields = parse_proc_stat_fields(tmem, raw)!;

    if (fields.len < 20) return linsys::PARSE_ERROR~;

    ulong? val = fields[19].to_ulong();

    if (catch val) return linsys::PARSE_ERROR~;

    ulong btime = system::boot_time()!;
    ulong clk   = system::clktck();

    if (clk == 0) return linsys::PARSE_ERROR~;

    return (double)btime + ((double)val / (double)clk);
}

fn String[]? parse_proc_stat_fields(Allocator allocator, String raw) @private => @pool() {
    sz rp = raw.rindex_of(")")!;

    if (rp + 2 >= raw.len || raw[rp + 1] != ' ') return linsys::PARSE_ERROR~;
    String after = raw[(rp + 2)..];

    String[] raw_fields = linsys::split_whitespace(after);

    List{String} fields;
    fields.init(allocator);
    defer fields.free();

    foreach (f : raw_fields) {
        if (f.len > 0) {
            fields.push(f);
        }
    }

    return fields.to_array(allocator);
}

fn CpuTimes? cpu_times_parse(String path) @private => @pool() {
    CpuTimes cpu = { };
    File file    = file::open(path, "r")!;
    defer (void)file.close();
    String raw      = linsys::read_file(file)!;
    String[] fields = parse_proc_stat_fields(tmem, raw)!;

    if (fields.len < 15) return linsys::PARSE_ERROR~;

    {
        double clk = system::clktck();
        if (clk <= 0.0) return linsys::PARSE_ERROR~;

        if (try double utime = fields[11].to_double()) {
            cpu.user = utime / clk;
        } else {
            linsys::push_error("cputimes::user", linsys::PARSE_ERROR);
        }
        if (try double stime = fields[12].to_double()) {
            cpu.system = stime / clk;
        } else {
            linsys::push_error("cputimes::system", linsys::PARSE_ERROR);
        }

        if (try double cutime = fields[13].to_double()) {
            cpu.children_user = cutime / clk;
        } else {
            linsys::push_error("cputimes::childre_user", linsys::PARSE_ERROR);
        }

        if (try double cstime = fields[14].to_double()) {
            cpu.children_system = cstime / clk;
        } else {
            linsys::push_error("cputimes::children_system", linsys::PARSE_ERROR);
        }
    }
    return cpu;
}

<*
 Read accumulated process CPU times.
 @param pid : `Process ID to inspect.`
 @return `CpuTimes, or a fault.`
 @require pid > 0 : "pid must be positive"
*>
fn CpuTimes? cpu_times(int pid) => @pool() {
    String p = string::tformat("/proc/%d/stat", pid);
    return cpu_times_parse(p)!;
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
    String p = string::tformat("/proc/%d/task/%d/stat", pid, tid);
    return cpu_times_parse(p)!;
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
    if (last.total_time <= first.total_time) return 0.0;

    ulong clk = system::clktck();
    if (clk == 0) return linsys::PARSE_ERROR~;

    double proc_delta = last.proc_time - first.proc_time;
    if (proc_delta < 0.0) return linsys::PROCESS_EXITED~;

    double total_delta = (double)(last.total_time - first.total_time) / (double)clk;

    return (proc_delta / total_delta) * 100.0;
}

<*
 Measure CPU use since the previous sample and update the baseline.
 @return `CPU usage as a percentage, or a fault.`
*>
fn double? ProcessPoller.cpu_percent(&self) {
    CpuSnapshot current = cpu_snapshot(self.pid)!;
    double pct          = cpu_percent_between(self.last_snapshot, current)!;
    self.last_snapshot = current;

    return pct;
}

<*
 Read current resident memory as a percentage of RAM.
 @return `Resident memory as a percentage of system RAM, or a fault.`
*>
fn double? ProcessPoller.memory_percent(&self) {
    return memory_percent(self.pid);
}

<*
 Read current cumulative I/O counters.
 @return `IoCounters, or a fault.`
*>
fn IoCounters? ProcessPoller.io_counters(&self) {
    return io_counters(self.pid);
}

<*
 Check whether the stored PID exists.
 @return `True if the process is currently visible.`
*>
fn bool ProcessPoller.exists(&self) => exists(self.pid);

<*
 Capture a CPU baseline without sleeping.
 @param pid : `Process ID to inspect.`
 @return `CpuSnapshot, or a fault.`
 @require pid > 0 : "pid must be positive"
*>
fn CpuSnapshot? cpu_snapshot(int pid) {
    CpuTimes times = cpu_times(pid)!;
    ulong total    = linsys::read_total_cpu_time()!;
    return { times.user + times.system, total };
}

<*
 Compare a saved baseline with a fresh sample.
 @param first : `Earlier CPU snapshot.`
 @param pid : `Process ID to inspect.`
 @return `CPU percentage since the supplied snapshot, or a fault.`
 @require pid > 0 : "pid must be positive"
*>
fn double? cpu_percent_from(CpuSnapshot first, int pid) {
    CpuTimes times = cpu_times(pid)!;
    ulong total2   = linsys::read_total_cpu_time()!;

    if (total2 <= first.total_time) return 0.0;

    ulong clk = system::clktck();
    if (clk == 0) return linsys::PARSE_ERROR~;

    double proc_delta  = (times.user + times.system) - first.proc_time;
    double total_delta = (double)(total2 - first.total_time) / (double)clk;

    if (proc_delta < 0.0) {
        return linsys::PROCESS_EXITED~;
    }

    return (proc_delta / total_delta) * 100.0;
}

<*
 Block for the interval in seconds and measure CPU use.
 @param pid : `Process ID to inspect.`
 @param interval : `Time to wait between samples, in seconds.`
 @return `CPU usage as a percentage, or a fault.`
 @require pid > 0 : "pid must be positive"
 @require interval >= 0.0 : "interval must be non-negative"
*>
fn double? cpu_percent(int pid, double interval) {
    CpuSnapshot snap = cpu_snapshot(pid)!;
    if (interval > (double)long::max / 1000.0) return linsys::INVALID_ARGUMENT~;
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
    return linsys::NOT_FOUND~;
}

<*
 Divide resident memory by total system RAM and multiply by 100.
 @param pid : `Process ID to inspect.`
 @return `Resident memory as a percentage of system RAM, or a fault.`
 @require pid > 0 : "pid must be positive"
*>
fn double? memory_percent(int pid) => @pool() {
    String p        = string::tformat("/proc/%d/status", pid);
    ulong vmrs      = parse_proc_ulong(p, "VmRSS")!;
    ulong total_mem = parse_proc_ulong("/proc/meminfo", "MemTotal")!;
    if (total_mem == 0) return 0.0;
    return ((double)vmrs / (double)total_mem) * 100.0;
}

<*
 Read cumulative process I/O counts and bytes.
 @param pid : `Process ID to inspect.`
 @return `IoCounters, or a fault.`
 @require pid > 0 : "pid must be positive"
*>
fn IoCounters? io_counters(int pid) => @pool() {
    IoCounters ioc = { };
    String path    = string::tformat("/proc/%d/io", pid);
    File file      = file::open(path, "r")!;
    defer (void)file.close();

    while (try line = io::treadline(&file)) {
        String[] split = line.split(tmem, ":");
        if (split.len < 2) {
            linsys::push_error("iocounters::line", linsys::PARSE_ERROR);
            continue;
        }

        String key = split[0].trim();
        ulong v    = 0;
        linsys::@try_field(v, split[1].trim().to_ulong(), "iocounters::value", 0);

        switch (key) {
            case "rchar": ioc.read_count = v;
            case "wchar": ioc.write_count = v;
            case "read_bytes": ioc.read_bytes = v;
            case "write_bytes": ioc.write_bytes = v;
        }
    }
    return ioc;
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

<*
 Deliver a Signal to the PID.
 @param pid : `Target process ID.`
 @param signal : `Signal to deliver.`
 @return `Success or a fault if the request fails.`
 @require pid > 1 : "cannot signal init process"
 @require pid > 0 : "pid must be positive"
*>
fn void? send_signal(int pid, Signal signal) {
    if (posix::kill(pid, (CInt)signal) == 0) return;
    switch (libc::errno()) {
        case EPERM: return linsys::PERMISSION_DENIED~;
        case ESRCH: return linsys::NO_SUCH_PROCESS~;
        default: return linsys::UNKNOWN~;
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

    while (queue.len() > 0) {
        int current = queue.pop()!;

        foreach (e : entries) {
            if (e.ppid != current) continue;

            result.push(e.pid);
            if (recursive) queue.push(e.pid);
        }
    }

    return result.to_array(allocator);
}

<*
 Look up the parent PID.
 @param pid : `Process ID to inspect.`
 @return `Parent process ID, or a fault.`
 @require pid > 0 : "pid must be positive"
*>
fn int? parent(int pid) => @pool() {
    String path = string::tformat("/proc/%d/stat", pid);
    File file   = file::open(path, "r")!;
    defer (void)file.close();
    char[4096] buf;
    sz n            = file.read(&buf)!;
    String stat     = (String)buf[:n];
    String[] fields = parse_proc_stat_fields(tmem, stat)!;
    if (fields.len < 2) return linsys::PARSE_ERROR~;
    return fields[1].to_int()!;
}

<*
 Read the nice value.
 @param pid : `Process ID to inspect.`
 @return `Current nice, or a fault.`
 @require pid > 0 : "pid must be positive"
*>
fn int? nice_get(int pid) {
    libc::errno_set((Errno)0);
    CInt p    = libc::getpriority(libc::PRIO_PROCESS, pid);
    Errno err = libc::errno();
    if (err == (Errno)0) return (int)p;

    switch (err) {
        case ESRCH: return linsys::NICE_NO_SUCH_PROCESS~;
        case EPERM:
        case EACCES: return linsys::NICE_PERMISSION_DENIED~;
        default: return linsys::NICE_INVALID~;
    }
}

<*
 Change the nice value.
 @param pid : `Target process ID.`
 @param value : `Requested nice value from -20 to 19.`
 @return `Success or a fault if the request fails.`
 @require pid > 0 : "pid must be positive"
 @require value >= -20 && value <= 19 : "nice value must be in range -20..19"
*>
fn void? nice_set(int pid, int value) {
    if (libc::setpriority(libc::PRIO_PROCESS, pid, value) != 0) {
        switch (libc::errno()) {
            case ESRCH: return linsys::NICE_NO_SUCH_PROCESS~;
            case EPERM: return linsys::NICE_PERMISSION_DENIED~;
            default: return linsys::NICE_INVALID~;
        }
    }
}

struct CpuSet {
    ulong[16] bits;
}

extern fn CInt sched_setaffinity(CInt pid, usz cpusetsize, CpuSet* mask) @private;
extern fn CInt sched_getaffinity(CInt pid, usz cpusetsize, CpuSet* mask) @private;

<*
 List allowed CPU indices.
 @param allocator : `Allocator for the returned data.`
 @param pid : `Process ID to inspect.`
 @return `Allowed CPU indices in caller-allocated storage, or a fault.`
 @require pid > 0 : "pid must be positive"
*>
fn int[]? cpu_affinity_get(Allocator allocator, int pid) {
    CpuSet cpu_set = { };
    if (sched_getaffinity((CInt)pid, @sizeof(cpu_set), &cpu_set) != 0) {
        switch (libc::errno()) {
            case ESRCH: return linsys::SCHED_NO_SUCH_PROCESS~;
            case EPERM: return linsys::SCHED_PERMISSION_DENIED~;
            default: return linsys::SCHED_INVALID~;
        }
    }

    int count = 0;
    int[1024] tmp;
    for (sz i = 0; i < 1024; i++) {
        if (cpu_set.bits[i / 64] & (1UL << (i % 64))) {
            tmp[count++] = (int)i;
        }
    }
    int[] output = mem::alloc::alloc_array(allocator, int, count);
    output[:count] = tmp[:count];
    return output;
}

<*
 Replace the allowed CPU set.
 @param pid : `Target process ID.`
 @param cpus : `Allowed logical CPU indices in the range 0 through 1023.`
 @return `Success or a fault if the request fails.`
 @require pid > 0 : "pid must be positive"
 @require cpus.len > 0 : "cpu affinity must have at least one cpu"
*>
fn void? cpu_affinity_set(int pid, int[] cpus) {
    CpuSet cpu_set = { };
    foreach (cpu : cpus) {
        if (cpu < 0 || cpu >= 1024) {
            return linsys::SCHED_INVALID~;
        }

        usz i = (usz)cpu;
        cpu_set.bits[i / 64] |= (ulong)1 << (i % 64);
    }

    if (sched_setaffinity((CInt)pid, @sizeof(cpu_set), &cpu_set) != 0) {
        switch (libc::errno()) {
            case ESRCH: return linsys::SCHED_NO_SUCH_PROCESS~;
            case EPERM: return linsys::SCHED_PERMISSION_DENIED~;
            default: return linsys::SCHED_INVALID~;
        }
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
            // should you use existing context??
            CpuTimes? ct = cpu_times_threads(pid, tid);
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
    if (!exists(pid)) return linsys::NO_SUCH_PROCESS~;
    ProcessInfo? p = info(tmem, pid);
    if (catch p) return linsys::UNKNOWN~;

    Passwd* pw = getpwuid((uint)p.uid);

    if (pw == null) {
        return linsys::USER_NOT_FOUND~;
    }

    return ((ZString)pw.pw_name).copy(allocator);
}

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

extern fn int stat(ZString path, Stat* statbuf) @private;

fn String? terminal_helper(Allocator allocator, ProcContext ctx) @private => @pool() {
    CFile stream = open_proc_stream(ctx, "stat")!;
    defer (void)libc::fclose(stream);

    char[4096] buf;
    ZString raw = libc::fgets(&buf, 4096, stream);

    if (raw == null) return linsys::IO_ERROR~;

    String content  = raw.str_view();
    String[] fields = parse_proc_stat_fields(tmem, content)!;

    if (fields.len <= 4) return linsys::PARSE_ERROR~;

    int tty_nr = fields[4].to_int()!;

    if (tty_nr == 0) return linsys::NO_TERMINAL~;

    Stat stat;

    PathList list = io::path::ls(tmem, (Path)"/dev/pts/")!;

    foreach (l : list) {
        String device = string::tformat("/dev/pts/%s", l);

        if (process::stat(device.zstr_tcopy(), &stat) != 0) continue;

        if (stat.st_rdev == (ulong)tty_nr) {
            return device.copy(allocator);
        }
    }

    foreach (l : io::path::ls(tmem, (Path)"/dev/")!) {
        if (!l.contains("tty")) continue;

        String device = string::tformat("/dev/%s", l);

        if (process::stat(device.zstr_tcopy(), &stat) != 0) continue;

        if (stat.st_rdev == (ulong)tty_nr) {
            return device.copy(allocator);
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
}

// TODO: Recheck this
<*
 Read the first valid cgroup entry. Release its allocated strings with the same allocator.
 @param allocator : `Allocator for the returned data.`
 @param pid : `Process ID to inspect.`
 @return `Cgroup entry with caller-owned strings, or a fault.`
 @require pid > 0 : "pid must be positive"
*>
fn ProcessCgroup? cgroup(Allocator allocator, int pid) => @pool() {
    ProcContext ctx = open_proc_context(pid)!;
    defer close_proc_context(ctx);

    CFile stream = open_proc_stream(ctx, "cgroup")!;
    defer (void)libc::fclose(stream);

    String content = linsys::read_proc_stream(tmem, stream)!;

    foreach (line : content.tsplit("\n")) {
        line = line.trim();

        String[] fields = line.split(tmem, ":");
        if (fields.len < 3) continue;

        String controller  = fields[1].trim();
        String cgroup_path = fields[2].trim();

        if (cgroup_path.len == 0) continue;

        ProcessCgroup result = { };
        result.controllers = controller.copy(allocator);
        result.path = cgroup_path.copy(allocator);

        sz? slash = cgroup_path.rindex_of_char('/');
        if (catch slash) {
            result.name = cgroup_path.copy(allocator);
        } else {
            result.name = cgroup_path[slash + 1..].copy(allocator);
        }

        return result;
    }

    return linsys::NOT_FOUND~;
}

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
        case NamespaceType.PID: name = "pid";
        case NamespaceType.MOUNT: name = "mnt";
        case NamespaceType.NET: name = "net";
        case NamespaceType.IPC: name = "ipc";
        case NamespaceType.UTS: name = "uts";
        case NamespaceType.USER: name = "user";
        case NamespaceType.CGROUP: name = "cgroup";
        case NamespaceType.TIME: name = "time";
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
extern fn int sched_rr_get_interval(int pid, Timespec* interval);

<*
 Read scheduling policy and priority.
 @param pid : `Process ID to inspect.`
 @return `SchedulingInfo, or a fault.`
*>
fn SchedulingInfo? scheduling(int pid) => @pool() {
    int policy = sched_getscheduler(pid);
    if (policy < 0) return linsys::errno_to_fault()~;

    SchedParam param;
    if (sched_getparam(pid, &param) != 0) return linsys::errno_to_fault()~;

    SchedulingInfo result;
    result.policy = (SchedulingPolicy)policy;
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
    Timespec interval;

    if (sched_rr_get_interval(pid, &interval) != 0) return linsys::errno_to_fault()~;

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

