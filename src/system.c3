module linsys::system;
import linsys @public;
import std::io;
import std::io::file;
import libc;
import std::core::string;
import std::collections::list;
import std::net;
import std::os::posix;
import std::thread;
import std::collections::maybe;

<*
 Cumulative processor time by category in seconds. cpu is the logical CPU index,
 or -1 for the aggregate. Guest time is reported separately, not counted again in user or nice time.
*>
struct SystemCpuTimes {
    double user;
    double nice;
    double system;
    double idle;
    double iowait;
    double irq;
    double softirq;
    double steal;
    double guest;
    double guest_nice;
    int cpu; // -1 for the aggregate
}

<*
 Total and idle ticks used to calculate busy time between samples. cpu is the logical
 CPU index, or -1 for the aggregate.
*>
struct SystemCpuSnapshot {
    ulong total;
    ulong idle;
    int cpu; // -1 for the aggregate
}

<*
 Logical processor and physical core counts. A zero physical count with a field
 error means topology was unavailable.
*>
struct CpuCount {
    int logical;
    int physical;
}

<*
 Current, minimum and maximum CPU frequencies in MHz, with the logical CPU index.
*>
struct CpuFreq {
    double current;
    double min;
    double max;
    int cpu;
}

<*
 System context switch, interrupt and optional system call counts.
*>
struct CpuStats {
    ulong ctx_switches;
    ulong interrupts;
    ulong soft_interrupts;
    Maybe{ulong} syscalls;
}

<*
 Average system load over one, five and fifteen minutes.
*>
struct LoadAvg {
    double one;
    double five;
    double fifteen;
}

<*
 Processor identification, clock speed, cache and supported features, with the logical CPU index.
*>
struct CpuInfo {
    String vendor;
    String model;
    double mhz;
    int cache_size;
    int cores;
    int siblings;
    String flags;
    int cpu;
}

<*
 CPU utilization by category over a sampling interval.
*>
struct CpuUsage {
    double user_percent;
    double system_percent;
    double idle_percent;
    double iowait_percent;
}

<*
 Current and critical temperatures for a thermal zone.
*>
struct ThermalZones {
    String sensor;
    double current;
    double critical;
}

<*
 Stall percentages over 10, 60 and 300 seconds and cumulative stall time in microseconds.
*>
struct PressureMetrics {
    double avg10;
    double avg60;
    double avg300;
    ulong total;
}

extern fn CInt getpagesize() @private;

<*
 Read the system page size in bytes.
 @return `Page size in bytes, or a fault.`
*>
fn ulong? get_page_size() {
    CInt size = getpagesize();

    if (size <= 0) {
        return linsys::IO_ERROR~;
    }

    return (ulong)size;
}

<*
 Subtract the previous count. A decrease returns COUNTER_RESET.
 @param previous : `Earlier counter reading.`
 @param current : `Later reading from the same source.`
 @return `Counter increase, or COUNTER_RESET if the counter decreased.`
*>
fn ulong? counter_delta(ulong previous, ulong current) {
    if (current < previous) {
        return linsys::COUNTER_RESET~;
    }

    return current - previous;
}


fn SystemCpuTimes? parse_cpu_times(String line) @private {
    String[] fields = linsys::split_whitespace(line);

    if (fields.len < 5) {
        return linsys::PARSE_ERROR~;
    }

    SystemCpuTimes ct = { .cpu = -1 };
    if (fields[0] != "cpu") {
        if (!fields[0].starts_with("cpu")) return linsys::PARSE_ERROR~;
        ct.cpu = fields[0][3..].to_int()!;
        if (ct.cpu < 0) return linsys::PARSE_ERROR~;
    }

    ulong user       = 0;
    ulong nice       = 0;
    ulong system     = 0;
    ulong idle       = 0;
    ulong iowait     = 0;
    ulong irq        = 0;
    ulong softirq    = 0;
    ulong steal      = 0;
    ulong guest      = 0;
    ulong guest_nice = 0;

    user = fields[1].to_ulong()!;
    nice = fields[2].to_ulong()!;
    system = fields[3].to_ulong()!;
    idle = fields[4].to_ulong()!;
    if (fields.len > 5) iowait = fields[5].to_ulong()!;
    if (fields.len > 6) irq = fields[6].to_ulong()!;
    if (fields.len > 7) softirq = fields[7].to_ulong()!;
    if (fields.len > 8) steal = fields[8].to_ulong()!;
    if (fields.len > 9) guest = fields[9].to_ulong()!;
    if (fields.len > 10) guest_nice = fields[10].to_ulong()!;

    if (guest > user || guest_nice > nice) return linsys::PARSE_ERROR~;
    if (guest <= user) user -= guest;
    if (guest_nice <= nice) nice -= guest_nice;

    ulong hz = clktck();
    if (hz == 0) return linsys::PARSE_ERROR~;

    double scale = (double)hz;

    ct.user = (double)user / scale;
    ct.nice = (double)nice / scale;
    ct.system = (double)system / scale;
    ct.idle = (double)idle / scale;
    ct.iowait = (double)iowait / scale;
    ct.irq = (double)irq / scale;
    ct.softirq = (double)softirq / scale;
    ct.steal = (double)steal / scale;
    ct.guest = (double)guest / scale;
    ct.guest_nice = (double)guest_nice / scale;

    return ct;
}

<*
 Resource pressure when some or all tasks are stalled. Check some_valid and full_valid
 before interpreting the corresponding metrics.
*>
struct PressureInfo {
    PressureMetrics some;
    PressureMetrics full;
    bool some_valid;
    bool full_valid;
}

fn PressureInfo? parse_psi(String content, String ctx) @private => @pool() {
    PressureInfo info = { };

    foreach (line : content.tsplit("\n")) {
        String[] fields = linsys::split_whitespace(line);
        if (fields.len == 0) continue;

        PressureMetrics metrics = { };
        uint valid              = 0;
        for (int i = 1; i < fields.len; i++) {
            String[] kv = fields[i].split(tmem, "=");
            if (kv.len != 2) continue;

            switch (kv[0]) {
                case "avg10":
                    metrics.avg10 = kv[1].to_double()!;
                    valid |= 1;
                case "avg60":
                    metrics.avg60 = kv[1].to_double()!;
                    valid |= 2;
                case "avg300":
                    metrics.avg300 = kv[1].to_double()!;
                    valid |= 4;
                case "total":
                    metrics.total = kv[1].to_ulong()!;
                    valid |= 8;
            }
        }

        if (valid != 15) {
            linsys::push_error(ctx, linsys::PARSE_ERROR);
            continue;
        }

        switch (fields[0]) {
            case "some":
                info.some = metrics;
                info.some_valid = true;
            case "full":
                info.full = metrics;
                info.full_valid = true;
        }
    }

    if (!info.some_valid) return linsys::PARSE_ERROR~;
    return info;
}

<*
 Read CPU pressure stalls.
 @return `PressureInfo, or a fault.`
*>
fn PressureInfo? psi_cpu() => @pool() {
    File file = file::open("/proc/pressure/cpu", "r")!;
    defer (void)file.close();
    String content = linsys::read_file(file)!;
    return parse_psi(content, "psi_cpu");
}

<*
 Read memory pressure stalls.
 @return `PressureInfo, or a fault.`
*>
fn PressureInfo? psi_memory() => @pool() {
    File file = file::open("/proc/pressure/memory", "r")!;
    defer (void)file.close();
    String content = linsys::read_file(file)!;
    return parse_psi(content, "psi_memory");
}

<*
 Read I/O pressure stalls.
 @return `PressureInfo, or a fault.`
*>
fn PressureInfo? psi_io() => @pool() {
    File file = file::open("/proc/pressure/io", "r")!;
    defer (void)file.close();
    String content = linsys::read_file(file)!;
    return parse_psi(content, "psi_io");
}

<*
 Read cumulative CPU time by category.
 @return `SystemCpuTimes, or a fault.`
*>
fn SystemCpuTimes? cpu_times() => @pool() {
    File file = file::open("/proc/stat", "r")!;
    defer (void)file.close();

    String line = io::treadline(&file)!;

    if (!line.starts_with("cpu ")) {
        return linsys::PARSE_ERROR~;
    }

    return parse_cpu_times(line);
}

<*
 Read times for each CPU.
 @param allocator : `Allocator for the returned data.`
 @return `SystemCpuTimes records owned by the caller, or a fault. Release with free(allocator).`
*>
fn SystemCpuTimes[]? cpu_times_percpu(Allocator allocator) => @pool() {
    File file = file::open("/proc/stat", "r")!;
    defer (void)file.close();

    List{SystemCpuTimes} cpus;
    cpus.init(allocator);
    defer cpus.free();

    while (try line = io::treadline(&file)) {
        if (!line.starts_with("cpu")) continue;
        if (line.starts_with("cpu ")) continue;

        String[] fields = linsys::split_whitespace(line);
        if (fields.len == 0 || fields[0].len <= 3) continue;

        if (catch fields[0][3..].to_int()) continue;

        if (try SystemCpuTimes ct = parse_cpu_times(line)) {
            cpus.push(ct);
        } else {
            linsys::push_error("cpu_times_percpu::line", linsys::PARSE_ERROR);
        }
    }

    if (libc::ferror(file.file) != 0) return linsys::IO_ERROR~;

    return cpus.to_array(allocator);
}

<*
 Free each element and the backing slice.
 @param allocator : `Allocator used to create the value.`
*>
fn void SystemCpuTimes[].free(self, Allocator allocator) => linsys::free_slice(self, allocator);

<*
 Provide uniform cleanup for this value, which owns no heap storage.
 @param allocator : `Allocator used to create the value.`
*>
fn void SystemCpuTimes.free(self, Allocator allocator) => linsys::free_fields(self, allocator);

<*
 Capture an aggregate utilization sample.
 @return `SystemCpuSnapshot, or a fault.`
*>
fn SystemCpuSnapshot? cpu_snapshot() => @pool() {
    File file = file::open("/proc/stat", "r")!;
    defer (void)file.close();
    String line = io::treadline(&file)!;
    if (!line.starts_with("cpu ")) return linsys::PARSE_ERROR~;
    String[] fields = linsys::split_whitespace(line);
    ulong total     = cpu_total_ticks(fields)!;
    ulong idle      = fields[4].to_ulong()!;

    if (fields.len > 5) {
        ulong wait = fields[5].to_ulong()!;
        if (wait > ulong::max - idle) return linsys::PARSE_ERROR~;
        idle += wait;
    }

    return { .total = total, .idle = idle, .cpu = -1 };
}

fn ulong? cpu_total_ticks(String[] fields) @private {
    if (fields.len < 5) {
        return linsys::PARSE_ERROR~;
    }

    ulong total = 0;

    for (usz i = 1; i < fields.len && i <= 8; i++) {
        ulong value = fields[i].to_ulong()!;

        if (value > ulong::max - total) {
            return linsys::PARSE_ERROR~;
        }

        total += value;
    }

    return total;
}

<*
 Capture samples by CPU.
 @param allocator : `Allocator for the returned data.`
 @return `SystemCpuSnapshot records owned by the caller, or a fault. Release with free(allocator).`
*>
fn SystemCpuSnapshot[]? cpu_snapshot_percpu(Allocator allocator) => @pool() {
    File file = file::open("/proc/stat", "r")!;
    defer (void)file.close();

    List{SystemCpuSnapshot} snapshots;
    snapshots.init(allocator);
    defer snapshots.free();

    while (try line = io::treadline(&file)) {
        if (!line.starts_with("cpu") || line.starts_with("cpu ")) continue;
        String[] fields = linsys::split_whitespace(line);
        if (fields.len < 5 || fields[0].len <= 3) continue;

        int? cpu = fields[0][3..].to_int();
        if (catch cpu) continue;
        if (cpu < 0) continue;
        ulong? total = cpu_total_ticks(fields);

        if (catch total) {
            linsys::push_error("cpu_snapshot::total", linsys::PARSE_ERROR);
            continue;
        }

        ulong? idle = fields[4].to_ulong();
        if (catch idle) {
            linsys::push_error("cpu_snapshot::idle", linsys::PARSE_ERROR);
            continue;
        }
        if (fields.len > 5) {
            ulong? wait = fields[5].to_ulong();
            if (catch wait) {
                linsys::push_error("cpu_snapshot::iowait", linsys::PARSE_ERROR);
                continue;
            }
            if (wait > ulong::max - idle) continue;
            idle += wait;
        }

        snapshots.push({ .total = total, .idle = idle, .cpu = cpu });
    }
    if (libc::ferror(file.file) != 0) return linsys::IO_ERROR~;

    return snapshots.to_array(allocator);
}

<*
 Free each element and the backing slice.
 @param allocator : `Allocator used to create the value.`
*>
fn void SystemCpuSnapshot[].free(self, Allocator allocator) => linsys::free_slice(self, allocator);

<*
 Provide uniform cleanup for this value, which owns no heap storage.
 @param allocator : `Allocator used to create the value.`
*>
fn void SystemCpuSnapshot.free(self, Allocator allocator) => linsys::free_fields(self, allocator);

<*
 Compute busy percentage between samples of the same CPU. Invalid counter deltas
 yield zero; mismatched samples are reported through field errors.
 @param old : `Earlier CPU sample.`
 @param new : `Later sample for the same CPU or set of CPUs.`
 @return `CPU usage as a percentage.`
*>
fn double cpu_percent(SystemCpuSnapshot old, SystemCpuSnapshot new) {
    if (new.cpu != old.cpu || new.total <= old.total || new.idle < old.idle) {
        linsys::push_error("cpu_percent::sample", linsys::INVALID_ARGUMENT);
        return 0.0;
    }

    ulong total_delta = new.total - old.total;
    ulong idle_delta  = new.idle - old.idle;

    if ((idle_delta > total_delta) || (total_delta == 0)) return 0.0;

    return ((double)(total_delta - idle_delta) / (double)total_delta) * 100.0;
}

<*
 Compare CPUs by logical CPU index, regardless of array order. Both samples must contain
 the same unique CPU indices. Take a fresh baseline if the CPU set changes.
 @param allocator : `Allocator for the returned data.`
 @param old : `Earlier CPU sample.`
 @param new : `Later sample for the same CPU or set of CPUs.`
 @return `Caller-owned busy percentages in old snapshot order, or a fault.`
*>
fn double[]? cpu_percent_percpu(
    Allocator allocator,
    SystemCpuSnapshot[] old,
    SystemCpuSnapshot[] new
) {
    if (old.len != new.len) return linsys::INVALID_ARGUMENT~;

    double[] out   = mem::alloc::alloc_array(allocator, double, old.len);
    bool completed = false;
    defer if (!completed) mem::alloc::free(allocator, out);

    foreach (i, previous : old) {
        bool found = false;
        foreach (current : new) {
            if (previous.cpu != current.cpu) continue;
            if (found) return linsys::INVALID_ARGUMENT~;

            out[i] = cpu_percent(previous, current);
            found = true;
        }

        if (!found) return linsys::INVALID_ARGUMENT~;
        for (sz j = 0; j < i; j++) {
            if (old[j].cpu == previous.cpu) return linsys::INVALID_ARGUMENT~;
        }
    }

    completed = true;
    return out;
}

struct CpuCoreId @private {
    long package_id;
    long core_id;
}

extern fn CLong _online_cpus() @private;

<*
 Read CPU counts.
 @return `CpuCount, or a fault.`
*>
fn CpuCount? cpu_count() => @pool() {
    Path path         = path::new(tmem, "/sys/devices/system/cpu")!;
    PathList? entries = io::path::ls(tmem, path);

    if (catch entries) {
        CLong count = _online_cpus();
        if (count <= 0 || count > int::max) return linsys::NOT_FOUND~;
        linsys::push_error("cpu_count::physical", linsys::NOT_FOUND);
        return { .logical = (int)count };
    }

    List{CpuCoreId} ids;
    ids.init(tmem);
    defer ids.free();
    CpuCount count = { };

    foreach (entry : entries) {
        @pool() {
            String name = entry.file_tbasename()!;
            if (!name.starts_with("cpu")) continue;
            if (catch name[3..].to_int()) continue;
            String base = string::tformat("/sys/devices/system/cpu/%s", name);
            if (try ulong online = linsys::read_ulong_file(string::tformat("%s/online", base))) {
                if (online == 0) continue;
            }
            count.logical++;
            long package_id, core_id;

            bool found_package = false;
            bool found_core    = false;
            if (try ulong v = linsys::read_ulong_file(
                string::tformat("%s/topology/physical_package_id", base)
            )) {
                package_id = (long)v;
                found_package = true;
            }
            if (try ulong v = linsys::read_ulong_file(
                string::tformat("%s/topology/core_id", base)
            )) {
                core_id = (long)v;
                found_core = true;
            }
            if (!found_package || !found_core) continue;
            bool exists = false;
            foreach (id : ids) {
                if (id.package_id == package_id && id.core_id == core_id) {
                    exists = true;
                    break;
                }
            }
            if (!exists) {
                ids.push({ .package_id = package_id, .core_id = core_id });
                count.physical++;
            }
        };
    }
    return count;
}

<*
 Free each element and the backing slice.
 @param allocator : `Allocator used to create the value.`
*>
fn void CpuFreq[].free(self, Allocator allocator) => linsys::free_slice(self, allocator);

<*
 Provide uniform cleanup for this value, which owns no heap storage.
 @param allocator : `Allocator used to create the value.`
*>
fn void CpuFreq.free(self, Allocator allocator) => linsys::free_fields(self, allocator);

<*
 Read CPU 0 frequency data in MHz.
 @return `CpuFreq, or a fault.`
*>
fn CpuFreq? cpu_freq() => @pool() {
    CpuFreq cf = { .cpu = 0 };

    String base     = "/sys/devices/system/cpu/cpu0/cpufreq";
    String cur_path = string::tformat("%s/scaling_cur_freq", base);
    String min_path = string::tformat("%s/scaling_min_freq", base);
    String max_path = string::tformat("%s/scaling_max_freq", base);

    ulong current = 0;
    ulong minimum = 0;
    ulong maximum = 0;

    current = linsys::read_ulong_file(cur_path)!;
    linsys::@try_field(minimum, linsys::read_ulong_file(min_path), "cpu_freq::min", 0);
    linsys::@try_field(maximum, linsys::read_ulong_file(max_path), "cpu_freq::max", 0);

    cf.current = (double)current / 1000.0;
    cf.min = (double)minimum / 1000.0;
    cf.max = (double)maximum / 1000.0;

    return cf;
}

<*
 Read frequency data by CPU in MHz.
 @param allocator : `Allocator for the returned data.`
 @return `CpuFreq records owned by the caller, or a fault. Release with free(allocator).`
*>
fn CpuFreq[]? cpu_freq_percpu(Allocator allocator) => @pool() {
    Path path        = path::new(tmem, "/sys/devices/system/cpu")!;
    PathList entries = io::path::ls(tmem, path)!;
    List{CpuFreq} freqs;
    freqs.init(allocator);
    defer freqs.free();

    foreach (entry : entries) {
        @pool() {
            String name = entry.file_tbasename()!;
            if (!name.starts_with("cpu")) continue;
            int? cpu = name[3..].to_int();
            if (catch cpu) continue;
            if (cpu < 0) continue;

            String base    = string::tformat("/sys/devices/system/cpu/%s/cpufreq", name);
            ulong cur, min, max;
            ulong? current = linsys::read_ulong_file(string::tformat("%s/scaling_cur_freq", base));
            if (catch err = current) {
                linsys::push_error("cpufreq::current", err);
                continue;
            }
            cur = current;
            linsys::@try_field(
                min,
                linsys::read_ulong_file(string::tformat("%s/scaling_min_freq", base)),
                "cpufreq::min",
                0
            );
            linsys::@try_field(
                max,
                linsys::read_ulong_file(string::tformat("%s/scaling_max_freq", base)),
                "cpufreq::max",
                0
            );
            freqs.push(
                {
                    .current = (double)cur / 1000.0,
                    .min = (double)min / 1000.0,
                    .max = (double)max / 1000.0,
                    .cpu = cpu
                }
            );
        };
    }
    return freqs.to_array(allocator);
}

<*
 Read kernel CPU and scheduling counters.
 @return `CpuStats, or a fault.`
*>
fn CpuStats? cpu_stats() => @pool() {
    File file = file::open("/proc/stat", "r")!;
    defer (void)file.close();
    CpuStats stats = { };

    while (try line = io::treadline(&file)) {
        String[] fields = linsys::split_whitespace(line);

        if (fields.len < 2) {
            linsys::push_error("cpustats::line", linsys::PARSE_ERROR);
            continue;
        }

        switch (fields[0]) {
            case "ctxt":
                linsys::@try_field(
                    stats.ctx_switches,
                    fields[1].to_ulong(),
                    "cpustats::ctx_switches",
                    0
                );
            case "intr":
                linsys::@try_field(
                    stats.interrupts,
                    fields[1].to_ulong(),
                    "cpustats::interrupts",
                    0
                );
            case "softirq":
                linsys::@try_field(
                    stats.soft_interrupts,
                    fields[1].to_ulong(),
                    "cpustats::soft_interrupts",
                    0
                );
            case "syscalls":
                if (try ulong count = fields[1].to_ulong()) {
                    stats.syscalls.set(count);
                } else {
                    linsys::push_error("cpustats::syscalls", linsys::PARSE_ERROR);
                }
        }
    }

    if (libc::ferror(file.file) != 0) return linsys::IO_ERROR~;

    return stats;
}

<*
 Read 1, 5 and 15 minute load averages.
 @return `LoadAvg, or a fault.`
*>
fn LoadAvg? load_avg() => @pool() {
    File file = file::open("/proc/loadavg", "r")!;
    defer (void)file.close();

    while (try line = io::treadline(&file)) {
        String[] fields = linsys::split_whitespace(line);

        if (fields.len < 3) {
            return linsys::PARSE_ERROR~;
        }

        double one, five, fifteen;
        linsys::@try_field(one, fields[0].to_double(), "loadavg::one", 0);
        linsys::@try_field(five, fields[1].to_double(), "loadavg::five", 0);
        linsys::@try_field(fifteen, fields[2].to_double(), "loadavg::fifteen", 0);
        return { .one = one, .five = five, .fifteen = fifteen };
    }

    if (libc::ferror(file.file) != 0) return linsys::IO_ERROR~;
    return linsys::UNKNOWN~;
}

<*
 Read processor identification and capabilities.
 @param allocator : `Allocator for the returned data.`
 @return `CpuInfo records owned by the caller, or a fault. Release with free(allocator).`
*>
fn CpuInfo[]? cpu_info(Allocator allocator) => @pool() {
    File file = file::open("/proc/cpuinfo", "r")!;
    defer (void)file.close();

    List{CpuInfo} infos;
    infos.init(allocator);

    CpuInfo current  = { .cpu = -1 };
    bool transferred = false;

    defer {
        if (!transferred) {
            foreach (info : infos) {
                info.free(allocator);
            }

            current.free(allocator);
        }

        infos.free();
    }

    while (try line = io::treadline(&file)) {
        line = line.trim();

        if (line.len == 0) {
            if (current.cpu >= 0 || current.vendor.len > 0 || current.model.len > 0
                || current.flags.len > 0
                || current.cores > 0
                || current.siblings > 0
                || current.mhz > 0) {
                infos.push(current);
                current = { .cpu = -1 };
            }

            continue;
        }

        sz? colon = line.index_of_char(':');
        if (catch colon) continue;

        String key = line[:colon].trim();
        String val = line[colon + 1..].trim();

        switch (key) {
            case "processor":
                linsys::@try_field(current.cpu, val.to_int(), "cpuinfo::cpu", -1);
            case "vendor_id":
            case "CPU implementer":
                if (current.vendor.len > 0) {
                    mem::alloc::free(allocator, current.vendor);
                }
                current.vendor = val.copy(allocator);

            case "model name":
            case "Processor":
            case "Hardware":
                if (current.model.len > 0) {
                    mem::alloc::free(allocator, current.model);
                }
                current.model = val.copy(allocator);

            case "cpu MHz":
                linsys::@try_field(current.mhz, val.to_double(), "cpuinfo::mhz", 0);

            case "cache size":
                String size = val.strip_suffix(" KB").trim();

                linsys::@try_field(current.cache_size, size.to_int(), "cpuinfo::cache_size", 0);

            case "cpu cores":
                linsys::@try_field(current.cores, val.to_int(), "cpuinfo::cores", 0);

            case "siblings":
                linsys::@try_field(current.siblings, val.to_int(), "cpuinfo::siblings", 0);

            case "flags":
            case "Features":
                if (current.flags.len > 0) {
                    mem::alloc::free(allocator, current.flags);
                }
                current.flags = val.copy(allocator);
        }
    }
    if (libc::ferror(file.file) != 0) return linsys::IO_ERROR~;

    if (current.cpu >= 0 || current.vendor.len > 0 || current.model.len > 0
        || current.flags.len > 0
        || current.cores > 0
        || current.siblings > 0
        || current.mhz > 0) {
        infos.push(current);
        current = { .cpu = -1 };
    }

    CpuInfo[] output = infos.to_array(allocator);
    transferred = true;

    return output;
}

<*
 Free each element and the backing slice.
 @param allocator : `Allocator used to create the value.`
*>
fn void CpuInfo[].free(self, Allocator allocator) => linsys::free_slice(self, allocator);

<*
 Release the fields owned by this CpuInfo value.
 @param allocator : `Allocator used to create the value.`
*>
fn void CpuInfo.free(self, Allocator allocator) {
    if (self.vendor.len > 0) mem::alloc::free(allocator, self.vendor);
    if (self.model.len > 0) mem::alloc::free(allocator, self.model);
    if (self.flags.len > 0) mem::alloc::free(allocator, self.flags);
}

fn double thermal_critical(String base) @private => @pool() {
    for (int i = 0; i < 32; i++) {
        String type_path = string::tformat("%s/trip_point_%d_type", base, i);

        File? maybe_file = file::open(type_path, "r");
        if (catch maybe_file) continue;

        File f      = maybe_file;
        String type = "";

        if (try String line = io::treadline(&f)) {
            type = line.trim();
        }

        (void)f.close();

        if (type != "critical") continue;

        String temp_path = string::tformat("%s/trip_point_%d_temp", base, i);

        if (try ulong raw = linsys::read_ulong_file(temp_path)) {
            return (double)raw / 1000.0;
        }
    }

    return 0.0;
}

<*
 List thermal zone readings.
 @param allocator : `Allocator for the returned data.`
 @return `ThermalZones records owned by the caller, or a fault. Release with free(allocator).`
*>
fn ThermalZones[]? thermal_zones(Allocator allocator) => @pool() {
    Path path        = path::new(tmem, "/sys/class/thermal")!;
    PathList entries = io::path::ls(tmem, path)!;

    List{ThermalZones} temps;
    temps.init(allocator);

    bool transferred = false;

    defer {
        if (!transferred) {
            foreach (temp : temps) {
                temp.free(allocator);
            }
        }

        temps.free();
    }

    foreach (entry : entries) {
        @pool() {
            String name = entry.file_tbasename()!;

            if (!name.starts_with("thermal_zone")) continue;

            String base = string::tformat("/sys/class/thermal/%s", name);

            String temp_path = string::tformat("%s/temp", base);
            String type_path = string::tformat("%s/type", base);

            File? maybe_temp = file::open(temp_path, "r");

            if (catch err = maybe_temp) {
                linsys::push_error("thermal::temp", err);
                continue;
            }

            File tf = maybe_temp;
            defer (void)tf.close();

            File? maybe_type = file::open(type_path, "r");

            if (catch err = maybe_type) {
                linsys::push_error("thermal::type", err);
                continue;
            }

            File ty = maybe_type;
            defer (void)ty.close();

            String? maybe_temp_content = linsys::read_file(tf);

            if (catch err = maybe_temp_content) {
                linsys::push_error("thermal::temp", err);
                continue;
            }

            String? maybe_type_content = linsys::read_file(ty);

            if (catch err = maybe_type_content) {
                linsys::push_error("thermal::type", err);
                continue;
            }

            long? maybe_value = maybe_temp_content.trim().to_long();

            if (catch err = maybe_value) {
                linsys::push_error("thermal::temp", err);
                continue;
            }

            String type_name = maybe_type_content.trim();

            temps.push(
                {
                    .sensor = type_name.copy(allocator),
                    .current = (double)maybe_value / 1000.0,
                    .critical = thermal_critical(base),
                }
            );
        };
    }

    ThermalZones[] output = temps.to_array(allocator);
    transferred = true;

    return output;
}

<*
 Free each element and the backing slice.
 @param allocator : `Allocator used to create the value.`
*>
fn void ThermalZones[].free(self, Allocator allocator) => linsys::free_slice(self, allocator);

<*
 Release the fields owned by this ThermalZones value.
 @param allocator : `Allocator used to create the value.`
*>
fn void ThermalZones.free(self, Allocator allocator) => linsys::free_fields(self, allocator);

<*
 Compute a category breakdown between CPU time samples.
 @param old : `Earlier CPU sample.`
 @param new : `Later sample for the same CPU or set of CPUs.`
 @return `CPU time percentages by category.`
*>
fn CpuUsage cpu_usage(SystemCpuTimes old, SystemCpuTimes new) {
    CpuUsage usage = { };

    if (old.cpu != new.cpu) return usage;

    double old_total = old.user + old.nice + old.system + old.idle + old.iowait + old.irq
        + old.softirq
        + old.steal
        + old.guest
        + old.guest_nice;

    double new_total = new.user + new.nice + new.system + new.idle + new.iowait + new.irq
        + new.softirq
        + new.steal
        + new.guest
        + new.guest_nice;

    double delta = new_total - old_total;

    if (delta <= 0.0) return usage;

    double user   = new.user - old.user;
    double system = new.system - old.system;
    double idle   = new.idle - old.idle;
    double iowait = new.iowait - old.iowait;

    if (user < 0 || system < 0 || idle < 0 || iowait < 0) {
        return usage;
    }

    usage.user_percent = user / delta * 100.0;
    usage.system_percent = system / delta * 100.0;
    usage.idle_percent = idle / delta * 100.0;
    usage.iowait_percent = iowait / delta * 100.0;

    return usage;
}

<*
 Read uptime in seconds.
 @return `Elapsed seconds since boot, or a fault.`
*>
fn double? uptime() {
    @pool() {
        File file = file::open("/proc/uptime", "r")!;
        defer (void)file.close();
        String content  = linsys::read_file(file)!;
        String[] fields = linsys::split_whitespace(content.trim());
        if (fields.len < 1) return linsys::NOT_FOUND~;
        return fields[0].to_double();
    };
}

<*
 Read the host name.
 @param allocator : `Allocator for the returned data.`
 @return `Host name in caller-allocated storage, or a fault.`
*>
fn String? hostname(Allocator allocator) => @pool() {
    File file = file::open("/proc/sys/kernel/hostname", "r")!;
    defer (void)file.close();
    return linsys::read_file(file)!.trim().copy(allocator);
}

<*
 Read the kernel version.
 @param allocator : `Allocator for the returned data.`
 @return `Kernel version string in caller-allocated storage, or a fault.`
*>
fn String? kernel_version(Allocator allocator) => @pool() {
    File file = file::open("/proc/sys/kernel/osrelease", "r")!;
    defer (void)file.close();
    return linsys::read_file(file)!.trim().copy(allocator);
}

<*
 Read PRETTY_NAME from os-release.
 @param allocator : `Allocator for the returned data.`
 @return `Distribution display name in caller-allocated storage, or a fault.`
*>
fn String? os_release(Allocator allocator) => @pool() {
    File file = file::open("/etc/os-release", "r")!;
    defer (void)file.close();

    while (try line = io::treadline(&file)) {
        if (!line.starts_with("PRETTY_NAME=")) continue;
        String val = line.strip_prefix("PRETTY_NAME=").trim();
        if (val.len >= 2 && val[0] == '"' && val[val.len - 1] == '"') {
            val = val[1:val.len - 2];
        }
        return val.copy(allocator);
    }

    if (libc::ferror(file.file) != 0) return linsys::IO_ERROR~;
    return linsys::NOT_FOUND~;
}

<*
 Read the boot timestamp in Unix seconds.
 @return `Unix timestamp in seconds, or a fault.`
*>
fn ulong? boot_time() {
    return read_boot_time();
}

fn ulong? read_boot_time() @private {
    File file = file::open("/proc/stat", "r")!;
    defer (void)file.close();

    while (try line = io::treadline(&file)) {
        if (!line.starts_with("btime ")) continue;

        return line.strip_prefix("btime ").trim().to_ulong();
    }
    if (libc::ferror(file.file) != 0) return linsys::IO_ERROR~;

    return linsys::PARSE_ERROR~;
}

<*
 Get clock ticks per second using the system clock tick rate.
 @return `Clock ticks per second, or zero if unavailable.`
*>
macro ulong clktck() {
    return read_clktck() ?? 0;
}

// getconf CLK_TCK
extern fn CLong _clktck() @private;

fn ulong? read_clktck() @private {
    CLong hz = _clktck();
    if (hz <= 0) return linsys::IO_ERROR~;
    return (ulong)hz;
}

<*
 One logged-in user session.
*>
struct Users {
    String name;
    String terminal;
    String host;
    long started;
    int pid;
}

struct Utmp {
    int pid;
    long started;
    char[32] user;
    char[32] line;
    char[256] host;
}

extern fn void _utmp_begin() @private @link("pthread");
extern fn void _utmp_end() @private;
extern fn CInt _utmp_next(Utmp* entry) @private;

fn String? utmp_string(char* value, sz capacity, Allocator allocator) @private => @pool() {
    sz len = 0;

    while (len < capacity && value[len] != 0) {
        len++;
    }

    return ((String)value[..len]).copy(allocator);
}

<*
 List login sessions.
 @param allocator : `Allocator for the returned data.`
 @return `Users records owned by the caller, or a fault. Release with free(allocator).`
*>
fn Users[]? users(Allocator allocator) => @pool() {
    List{Users} result;
    result.init(allocator);
    bool transferred = false;

    defer {
        if (!transferred) {
            foreach (entry : result) {
                entry.free(allocator);
            }
        }

        result.free();
    }

    _utmp_begin();
    defer _utmp_end();

    while (true) {
        Utmp entry;
        int status = _utmp_next(&entry);
        if (status < 0) return linsys::errno_to_fault()~;
        if (status == 0) break;

        Users user            = { };
        bool user_transferred = false;


        {
            defer if (!user_transferred) user.free(allocator);

            user.name = utmp_string(&entry.user, 32, allocator)!;

            user.terminal = utmp_string(&entry.line, 32, allocator)!;

            user.host = utmp_string(&entry.host, 256, allocator)!;

            user.started = entry.started;
            user.pid = entry.pid;

            result.push(user);
            user_transferred = true;
        }
    }

    Users[] output = result.to_array(allocator);
    transferred = true;

    return output;
}

<*
 Release the fields owned by this Users value.
 @param allocator : `Allocator used to create the value.`
*>
fn void Users.free(self, Allocator allocator) => linsys::free_fields(self, allocator);

<*
 Free each element and the backing slice.
 @param allocator : `Allocator used to create the value.`
*>
fn void Users[].free(self, Allocator allocator) => linsys::free_slice(self, allocator);

// Will need to split Cgroups, if it becomes fairly large

<*
 Cgroup path, name and associated controllers.
*>
struct Cgroup {
    String path;
    String name;
    String[] controllers;
}

<*
 Resource usage and limits for a cgroup. Memory is in bytes and CPU usage is cumulative
 microseconds. ulong::max denotes an unlimited memory or PID limit. Check the corresponding
 validity flags before interpreting fields.
*>
struct CgroupInfo {
    String path;

    ulong memory_current;
    ulong memory_max;

    ulong cpu_usage;
    ulong pids_current;
    ulong pids_max;

    bool memory_current_valid;
    bool memory_max_valid;
    bool cpu_usage_valid;
    bool pids_current_valid;
    bool pids_max_valid;
}

fn void? cgroup_walk(Allocator allocator, String path, List{Cgroup}* result) @private => @pool() {
    PathList entries = io::path::ls(tmem, (Path)path)!;

    foreach (entry : entries) {
        String child = string::tformat("%s/%s", path, entry.file_tbasename()!);

        if (!path::is_dir((Path)child)) continue;

        String controllers_path = string::tformat("%s/cgroup.controllers", child);

        List{String} controllers;
        controllers.init(allocator);

        bool controllers_transferred = false;


        {
            defer {
                if (!controllers_transferred) {
                    foreach (controller : controllers) {
                        mem::alloc::free(allocator, controller);
                    }
                }

                controllers.free();
            }

            File? maybe_file = file::open(controllers_path, "r");

            if (try File f = maybe_file) {
                defer (void)f.close();

                if (try line = io::treadline(&f)) {
                    String[] fields = linsys::split_whitespace(line);

                    foreach (field : fields) {
                        controllers.push(field.copy(allocator));
                    }
                }
            }

            Cgroup group           = { };
            bool group_transferred = false;


            {
                defer if (!group_transferred) group.free(allocator);

                group.path = child.copy(allocator);

                sz? slash = child.rindex_of_char('/');

                if (catch slash) {
                    group.name = child.copy(allocator);
                } else {
                    group.name = child[slash + 1..].copy(allocator);
                }

                group.controllers = controllers.to_array(allocator);
                controllers_transferred = true;

                result.push(group);
                group_transferred = true;
            }
        }

        cgroup_walk(allocator, child, result)!;
    }
}

<*
 Free each element and the backing slice.
 @param allocator : `Allocator used to create the value.`
*>
fn void Cgroup[].free(self, Allocator allocator) => linsys::free_slice(self, allocator);

<*
 Release the fields owned by this Cgroup value.
 @param allocator : `Allocator used to create the value.`
*>
fn void Cgroup.free(self, Allocator allocator) {
    mem::alloc::free(allocator, self.path);
    mem::alloc::free(allocator, self.name);

    foreach (controller : self.controllers) {
        mem::alloc::free(allocator, controller);
    }

    mem::alloc::free(allocator, self.controllers);
}

<*
 List cgroup controllers.
 @param allocator : `Allocator for the returned data.`
 @return `Cgroup records owned by the caller, or a fault. Release with free(allocator).`
*>
fn Cgroup[]? cgroups(Allocator allocator) => @pool() {
    List{Cgroup} result;
    result.init(allocator);

    bool transferred = false;

    defer {
        if (!transferred) {
            foreach (group : result) {
                group.free(allocator);
            }
        }

        result.free();
    }

    cgroup_walk(allocator, "/sys/fs/cgroup", &result)!;

    Cgroup[] output = result.to_array(allocator);
    transferred = true;

    return output;
}

fn bool contains_controller(String controllers, String controller) @private {
    foreach (item : controllers.tsplit(",")) {
        if (item == controller) return true;
    }
    return false;
}

fn String? cgroup_mount(
    Allocator allocator,
    String mountinfo,
    String path,
    String controller
) @private => @pool() {
    String best  = "";
    usz best_len = 0;

    foreach (line : mountinfo.tsplit("\n")) {
        String[] fields = linsys::split_whitespace(line);
        if (fields.len < 10) continue;

        usz sep = 6;
        while (sep < fields.len && fields[sep] != "-") sep++;
        if (sep + 3 >= fields.len) continue;

        if (controller == "") {
            if (fields[sep + 1] != "cgroup2") continue;
        } else {
            if (fields[sep + 1] != "cgroup" || !contains_controller(
                fields[sep + 3],
                controller
            )) continue;
        }

        String root  = linsys::unescape_mount_field(tmem, fields[3]);
        String point = linsys::unescape_mount_field(tmem, fields[4]);
        String suffix;

        if (root == "/") {
            suffix = path;
        } else if (path == root) {
            suffix = "";
        } else if (path.starts_with(root) && path.len > root.len && path[root.len] == '/') {
            suffix = path[root.len..];
        } else {
            continue;
        }

        if (root.len < best_len) continue;
        best_len = root.len;
        best = suffix == "/" || suffix == "" ? point : string::tformat("%s%s", point, suffix);
    }

    if (best == "") return linsys::NOT_FOUND~;
    return best.copy(allocator);
}

fn ulong? parse_cgroup_limit(String value) @private {
    if (value.trim() == "max") return ulong::max;
    return value.trim().to_ulong();
}

fn ulong? cgroup_limit(String path) @private => @pool() {
    File file = file::open(path, "r")!;
    defer (void)file.close();
    return parse_cgroup_limit(io::treadline(&file)!);
}

fn ulong? parse_cgroup_cpu(String content) @private => @pool() {
    foreach (line : content.tsplit("\n")) {
        String[] fields = linsys::split_whitespace(line);
        if (fields.len < 2 || fields[0] != "usage_usec") continue;
        return fields[1].to_ulong();
    }

    return linsys::NOT_FOUND~;
}

fn ulong? cgroup_cpu(String base) @private => @pool() {
    File file = file::open(string::tformat("%s/cpu.stat", base), "r")!;
    defer (void)file.close();
    return parse_cgroup_cpu(linsys::read_file(file)!);
}

<*
 Read resource usage and limits for the current process cgroup. Resolve its membership
 through mountinfo; support both cgroup v1 and v2.
 @param allocator : `Allocator for the returned data.`
 @return `CgroupInfo owned by the caller, or a fault. Release with free(allocator).`
*>
fn CgroupInfo? cgroup_info(Allocator allocator) => @pool() {
    File membership = file::open("/proc/self/cgroup", "r")!;
    defer (void)membership.close();

    File mounts = file::open("/proc/self/mountinfo", "r")!;
    defer (void)mounts.close();

    String content   = linsys::read_file(membership)!;
    String mountinfo = linsys::read_file(mounts)!;
    return read_cgroup_info(allocator, content, mountinfo);
}

fn CgroupInfo? read_cgroup_info(
    Allocator allocator,
    String content,
    String mountinfo
) @private => @pool() {
    CgroupInfo info     = { };
    String cg_path      = "";
    String unified_base = "";
    String memory_base  = "";
    String cpu_base     = "";
    String pids_base    = "";

    foreach (line : content.tsplit("\n")) {
        if (line.len == 0) continue;

        sz first           = line.index_of_char(':')!;
        String rest        = line[first + 1..];
        sz second          = rest.index_of_char(':')!;
        String controllers = rest[:second];
        String path        = rest[second + 1..];

        if (!path.starts_with("/")) return linsys::PARSE_ERROR~;
        foreach (part : path.tsplit("/")) {
            if (part == ".." || part == ".") return linsys::NOT_SUPPORTED~;
        }

        if (controllers == "") {
            cg_path = path;
            unified_base = cgroup_mount(tmem, mountinfo, path, "") ?? "";
        } else {
            if (cg_path == "") cg_path = path;
            if (contains_controller(controllers, "memory")) {
                memory_base = cgroup_mount(tmem, mountinfo, path, "memory") ?? "";
            }
            if (contains_controller(controllers, "cpuacct")) {
                cpu_base = cgroup_mount(tmem, mountinfo, path, "cpuacct") ?? "";
            }
            if (contains_controller(controllers, "pids")) {
                pids_base = cgroup_mount(tmem, mountinfo, path, "pids") ?? "";
            }
        }
    }

    if (cg_path == "") return linsys::NOT_FOUND~;
    if (unified_base == "" && memory_base == "" && cpu_base == "" && pids_base == "") {
        return linsys::NOT_FOUND~;
    }

    // Hybrid systems can have controllers distributed across v1 and v2.
    if (unified_base != "") {
        if (try ulong v = linsys::read_ulong_file(
            string::tformat("%s/memory.current", unified_base)
        )) {
            info.memory_current = v;
            info.memory_current_valid = true;
        }
        if (try ulong v = cgroup_limit(string::tformat("%s/memory.max", unified_base))) {
            info.memory_max = v;
            info.memory_max_valid = true;
        }
        if (try ulong v = cgroup_cpu(unified_base)) {
            info.cpu_usage = v;
            info.cpu_usage_valid = true;
        }
        if (try ulong v = linsys::read_ulong_file(
            string::tformat("%s/pids.current", unified_base)
        )) {
            info.pids_current = v;
            info.pids_current_valid = true;
        }
        if (try ulong v = cgroup_limit(string::tformat("%s/pids.max", unified_base))) {
            info.pids_max = v;
            info.pids_max_valid = true;
        }
    }

    if (memory_base != "") {
        if (try ulong v = linsys::read_ulong_file(
            string::tformat("%s/memory.usage_in_bytes", memory_base)
        )) {
            info.memory_current = v;
            info.memory_current_valid = true;
        }

        if (try ulong v = cgroup_limit(string::tformat("%s/memory.limit_in_bytes", memory_base))) {
            // The v1 64-bit kernel unlimited sentinel is LONG_MAX rounded down to a page.
            ulong page_size = get_page_size() ?? 4096;
            ulong sentinel  = (ulong)long::max / page_size * page_size;
            info.memory_max = v >= sentinel ? ulong::max : v;
            info.memory_max_valid = true;
        }
    }

    if (cpu_base != "") {
        if (try ulong v = linsys::read_ulong_file(string::tformat("%s/cpuacct.usage", cpu_base))) {
            info.cpu_usage = v / 1000;
            info.cpu_usage_valid = true;
        }
    }

    if (pids_base != "") {
        if (try ulong v = linsys::read_ulong_file(string::tformat("%s/pids.current", pids_base))) {
            info.pids_current = v;
            info.pids_current_valid = true;
        }
        if (try ulong v = cgroup_limit(string::tformat("%s/pids.max", pids_base))) {
            info.pids_max = v;
            info.pids_max_valid = true;
        }
    }

    if (!info.memory_current_valid) linsys::push_error("cgroup::memory_current", linsys::NOT_FOUND);
    if (!info.memory_max_valid) linsys::push_error("cgroup::memory_max", linsys::NOT_FOUND);
    if (!info.cpu_usage_valid) linsys::push_error("cgroup::cpu_usage", linsys::NOT_FOUND);
    if (!info.pids_current_valid) linsys::push_error("cgroup::pids_current", linsys::NOT_FOUND);
    if (!info.pids_max_valid) linsys::push_error("cgroup::pids_max", linsys::NOT_FOUND);

    info.path = cg_path.copy(allocator);
    return info;
}

<*
 Release the fields owned by this CgroupInfo value.
 @param allocator : `Allocator used to create the value.`
*>
fn void CgroupInfo.free(self, Allocator allocator) {
    if (self.path.len > 0) mem::alloc::free(allocator, self.path);
}

<*
 Free each element and the backing slice.
 @param allocator : `Allocator used to create the value.`
*>
fn void CgroupInfo[].free(self, Allocator allocator) => linsys::free_slice(self, allocator);


// tests
fn void test_system_cpu_times() @test {
    SystemCpuTimes? times_opt = cpu_times();
    if (catch err = times_opt) return;

    assert(times_opt.user >= 0.0);
    assert(times_opt.idle >= 0.0);
}

fn void test_system_cpu_times_percpu() @test {
    linsys::@tracker(; Allocator alloc) {
        SystemCpuTimes[]? sc = system::cpu_times_percpu(alloc);
        if (catch sc) return;
        sc.free(alloc);
    };
}

fn void test_system_cpusnapshot() @test {
    @assert_leak() {
        SystemCpuSnapshot? sc = system::cpu_snapshot();
    };
}

fn void test_system_cpu_snapshot_percpu() @test {
    linsys::@tracker(; Allocator alloc) {
        SystemCpuSnapshot[]? sc = system::cpu_snapshot_percpu(alloc);
        if (catch sc) return;
        sc.free(alloc);
    };
}

fn void test_system_cpu_freq() @test {
    @assert_leak() {
        CpuFreq? sc = system::cpu_freq();
        if (catch sc) return;
    };
}

fn void test_cpu_freq_percpu() @test {
    linsys::@tracker(; Allocator alloc) {
        CpuFreq[]? sc = system::cpu_freq_percpu(alloc);
        if (catch sc) return;
        sc.free(alloc);
    };
}

fn void test_cpustats() @test {
    @assert_leak() {
        CpuStats? sc = system::cpu_stats();
        if (catch sc) return;
    };
}

fn void test_loadavg() @test {
    @assert_leak() {
        LoadAvg? sc = system::load_avg();
        if (catch sc) return;
    };
}

fn void test_cpu_info() @test {
    linsys::@tracker(; Allocator alloc) {
        CpuInfo[]? sc = system::cpu_info(alloc);
        if (catch sc) return;
        sc.free(alloc);
    };
}

fn void test_uptime() @test {
    @assert_leak() {
        double? sc = system::uptime();
        if (catch sc) return;
    };
}

fn void test_hostname() @test {
    linsys::@tracker(; Allocator alloc) {
        String? name = system::hostname(alloc);
        if (catch name) return;
        mem::alloc::free(alloc, name);
    };
}

fn void test_kernel_version() @test {
    linsys::@tracker(; Allocator alloc) {
        String? ver = system::kernel_version(alloc);
        if (catch ver) return;
        mem::alloc::free(alloc, ver);
    };
}

fn void test_os_release() @test {
    linsys::@tracker(; Allocator alloc) {
        String? rel = system::os_release(alloc);
        if (catch rel) return;
        mem::alloc::free(alloc, rel);
    };
}

fn void test_boot_time() @test {
    @assert_leak() {
        ulong bt = system::boot_time()!!;
    };
}

fn void test_read_clktck() @test {
    @assert_leak() {
        ulong bt = system::clktck();
    };
}


fn void test_system_cpu_counts() @test {
    CpuCount? counts_opt = cpu_count();
    if (catch err = counts_opt) return;

    assert(counts_opt.logical > 0);
    assert(counts_opt.physical >= 0);
    assert(counts_opt.logical >= counts_opt.physical);
}

fn void test_system_load_avg() @test {
    LoadAvg? load_opt = load_avg();
    if (catch err = load_opt) return;

    assert(load_opt.one >= 0.0);
    assert(load_opt.five >= 0.0);
    assert(load_opt.fifteen >= 0.0);
}

fn void test_system_uptime() @test {
    double? up_opt = uptime();
    if (catch err = up_opt) return;

    assert(up_opt > 0.0);
}

fn void test_system_hostname_and_kernel() @test {
    linsys::@tracker(; Allocator alloc) {
        String? host_opt = hostname(alloc);
        if (catch err = host_opt) return;
        defer mem::alloc::free(alloc, host_opt);
        assert(host_opt.len > 0);

        String? kern_opt = kernel_version(alloc);
        if (catch err = kern_opt) return;
        defer mem::alloc::free(alloc, kern_opt);
        assert(kern_opt.len > 0);
    };
}

fn void test_system_users() @test {
    linsys::@tracker(; Allocator alloc) {
        Users[]? users_opt = users(alloc);
        if (catch err = users_opt) return;

        Users[] usrs = users_opt;
        defer usrs.free(alloc);

        foreach (u : usrs) {
            assert(u.name.len > 0);
            assert(u.pid > 0);
        }
    };
}

fn void test_system_cgroup_info() @test {
    linsys::@tracker(; Allocator alloc) {
        CgroupInfo? cg_opt = cgroup_info(alloc);
        if (catch err = cg_opt) return;

        CgroupInfo cg = cg_opt;
        defer cg.free(alloc);

        assert(cg.path.len > 0);
        if (cg.memory_max_valid && cg.memory_max == ulong::max) {
            assert(cg.memory_max_valid);
        }
    };
}

fn void test_cpu_temp() @test {
    linsys::@tracker(; Allocator alloc) {
        ThermalZones[]? temps = system::thermal_zones(alloc);
        if (catch temps) return;
        temps.free(alloc);
    };
}

fn void test_sensor_battery() @test {
    linsys::@tracker(; Allocator alloc) {
        SensorBattery[]? batteries = sensors::batteries(alloc);
        if (catch batteries) return;
        batteries.free(alloc);
    };
}

fn void test_sensor_temperature() @test {
    linsys::@tracker(; Allocator alloc) {
        SensorTemperature[]? temps = sensors::temperatures(alloc);
        if (catch temps) return;
        temps.free(alloc);
    };
}

fn void test_sensor_poller() @test {
    linsys::@tracker(; Allocator alloc) {
        SensorPoller poller = sensors::sensor_poller(alloc)!!;
        poller.close();
    };
}


fn void test_cpu_snapshot_identity_order() @test {
    linsys::@tracker(; Allocator alloc) {
        SystemCpuSnapshot[2] a = {
            { .cpu = 0, .total = 100, .idle = 40 },
            { .cpu = 2, .total = 100, .idle = 10 }
        };

        SystemCpuSnapshot[2] b = {
            { .cpu = 2, .total = 200, .idle = 20 },
            { .cpu = 0, .total = 200, .idle = 90 }
        };

        double[] rates = cpu_percent_percpu(alloc, &a, &b)!!;
        defer mem::alloc::free(alloc, rates);
        assert(rates[0] == 50.0 && rates[1] == 90.0);

        b[1].cpu = 4;

        if (catch err = cpu_percent_percpu(alloc, &a, &b)) {
            assert(err == linsys::INVALID_ARGUMENT);
        } else {
            assert(false);
        }
    };
}

fn void test_cgroup_mount_paths() @test {
    @pool() {
        String mounts = "42 29 0:32 /slice /custom\\040mount rw - cgroup2 cgroup rw\n"
            "43 29 0:33 / /cg/memory rw - cgroup cgroup rw,memory\n";

        assert(cgroup_mount(tmem, mounts, "/slice/job", "")!! == "/custom mount/job");
        assert(cgroup_mount(tmem, mounts, "/demo", "memory")!! == "/cg/memory/demo");
        assert(parse_cgroup_limit("max")!! == ulong::max);
        assert(parse_cgroup_limit("0")!! == 0);
        assert(parse_cgroup_cpu("usage_usec 123\nuser_usec 100\n")!! == 123);
    };
}

fn void test_cpu_guest_accounting() @test {
    @pool() {
        SystemCpuTimes ct = parse_cpu_times("cpu0 100 10 20 70 0 0 0 0 40 5")!!;
        double hz         = (double)clktck();
        assert(ct.cpu == 0 && ct.user == 60.0 / hz && ct.guest == 40.0 / hz);
    };
}


fn void test_psi_parser_validity() @test {
    PressureInfo p = parse_psi("some avg10=0.00 avg60=1.25 avg300=2.50 total=1000\n", "psi")!!;
    assert(p.some_valid && !p.full_valid);
    assert(p.some.avg10 == 0.0 && p.some.avg60 == 1.25 && p.some.total == 1000);
}

fn void test_cgroup_v2_fixture() @test {
    linsys::@tracker(; Allocator alloc) {
        CgroupInfo info = read_cgroup_info(
            alloc,
            "0::/test\n",
            "42 29 0:32 /test test/fixtures/cgroup2 rw - cgroup2 cgroup rw\n"
        )!!;
        defer info.free(alloc);

        assert(info.memory_current_valid && info.memory_current == 0);
        assert(info.memory_max_valid && info.memory_max == ulong::max);
        assert(info.cpu_usage_valid && info.cpu_usage == 123456);
        assert(info.pids_current_valid && info.pids_current == 0);
        assert(info.pids_max_valid && info.pids_max == ulong::max);
    };
}

fn void test_cgroup_v1_fixture() @test {
    linsys::@tracker(; Allocator alloc) {
        String membership = "1:memory:/test\n2:cpu,cpuacct:/test\n3:pids:/test\n";
        String mounts = "42 29 0:32 /test test/fixtures/cgroup1/memory rw - cgroup cgroup rw,memory\n"
            "43 29 0:33 /test test/fixtures/cgroup1/cpuacct rw - cgroup cgroup rw,cpu,cpuacct\n"
            "44 29 0:34 /test test/fixtures/cgroup1/pids rw - cgroup cgroup rw,pids\n";

        CgroupInfo info = read_cgroup_info(alloc, membership, mounts)!!;
        defer info.free(alloc);

        assert(info.memory_current_valid && info.memory_current == 4096);
        assert(info.memory_max_valid && info.memory_max == ulong::max);
        assert(info.cpu_usage_valid && info.cpu_usage == 123456);
        assert(info.pids_current_valid && info.pids_current == 3);
        assert(info.pids_max_valid && info.pids_max == 64);
    };
}