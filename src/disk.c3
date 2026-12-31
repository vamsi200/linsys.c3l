module linsys::disk;
import linsys @public;
import std::io;
import libc;
import std::collections::list;
import std::collections::map;
import std::thread;
import std::math;

<*
 Mounted filesystem, its source, mount point and options.
*>
struct DiskPartition {
    String device;
    String mountpoint;
    String filesystem;
    String options;
    ulong maxfile;
}

<*
 Filesystem space in bytes. Percent uses the sum of used and available bytes as its denominator.
*>
struct DiskUsage {
    ulong total;
    ulong used;
    ulong free;
    double percent;
}

<*
 Format total capacity with binary units and two decimal places.
 @return `Formatted size backed by temporary storage.`
*>
fn String DiskUsage.total_human(self) => human_bytes(tmem, self.total);

<*
 Format used space with binary units and two decimal places.
 @return `Formatted size backed by temporary storage.`
*>
fn String DiskUsage.used_human(self) => human_bytes(tmem, self.used);

<*
 Format free space with binary units and two decimal places.
 @return `Formatted size backed by temporary storage.`
*>
fn String DiskUsage.free_human(self) => human_bytes(tmem, self.free);

<*
 Formatted disk capacity, usage and free space with an unformatted percentage.
*>
struct HumanDiskUsage {
    String total;
    String used;
    String _free;
    double percent;
}

fn String human_bytes(Allocator allocator, ulong bytes) @private {
    const String[6] UNITS = { "B", "KiB", "MiB", "GiB", "TiB", "PiB" };

    double value = (double)bytes;
    int unit     = 0;

    while (value >= 1024.0 && unit < 5) {
        value /= 1024.0;
        unit++;
    }

    return string::format(allocator, "%.2f %s", value, UNITS[unit]);
}

<*
 Release the fields owned by this HumanDiskUsage value.
 @param allocator : `Allocator used to create the value.`
*>
fn void HumanDiskUsage.free(self, Allocator allocator) => linsys::free_fields(self, allocator);

<*
 Cumulative block device operations, bytes transferred and time spent in milliseconds.
 major and minor identify the device, in_flight is an instantaneous request count.
 Check discard_valid and flush_valid before reading optional counters.
*>
struct DiskIoCounters {
    String name;
    ulong read_count;
    ulong write_count;

    ulong read_merged_count;
    ulong write_merged_count;

    ulong read_bytes;
    ulong write_bytes;

    ulong read_time;
    ulong write_time;
    ulong busy_time;

    ulong weighted_io_time;
    ulong in_flight;
    uint major;
    uint minor;

    ulong discard_count;
    ulong discard_merged_count;
    ulong discard_bytes;
    ulong discard_time;

    ulong flush_count;
    ulong flush_time;
    bool discard_valid;
    bool flush_valid;
}

struct Statvfs {
    ulong block_size;
    ulong fragment_size;
    ulong blocks;
    ulong blocks_free;
    ulong blocks_available;
    ulong files;
    ulong files_free;
    ulong files_available;
    ulong name_max;
}

extern fn int _statvfs(ZString path, Statvfs* buf) @private;

fn bool is_pseudo_filesystem(String fs) @private {
    switch (fs) {
        case "proc":
        case "sysfs":
        case "devpts":
        case "devtmpfs":
        case "cgroup":
        case "cgroup2":
        case "securityfs":
        case "debugfs":
        case "tracefs":
        case "configfs":
        case "pstore":
        case "bpf":
        case "mqueue":
        case "hugetlbfs":
        case "fusectl":
        case "autofs":
        case "rpc_pipefs":
        case "binfmt_misc":
        case "tmpfs":
        case "efivarfs":
        case "devfs":
        case "none":
        case "fuse.gvfsd-fuse":
        case "fuse.portal":
            return true;
        default:
            return false;
    }
}

<*
 List mounts. Pass false to filter pseudo filesystems.
 @param allocator : `Allocator for the returned data.`
 @param all : `Include pseudo filesystems when true (the default).`
 @return `DiskPartition records owned by the caller, or a fault. Release with free(allocator).`
*>
fn DiskPartition[]? partitions(Allocator allocator, bool all = true) => @pool() {
    File file = file::open("/proc/mounts", "r")!;
    defer (void)file.close();

    List{DiskPartition} parts;
    parts.init(allocator);

    bool transferred = false;

    defer {
        if (!transferred) {
            foreach (part : parts) {
                part.free(allocator);
            }
        }
        parts.free();
    }

    while (try line = io::treadline(&file)) {
        if (line.len == 0) continue;

        String[] fields = linsys::split_whitespace(line);

        if (fields.len < 4) {
            linsys::push_error("diskpartition::line", linsys::PARSE_ERROR);
            continue;
        }

        if (!all && is_pseudo_filesystem(fields[2])) {
            continue;
        }

        String mountpoint = linsys::unescape_mount_field(tmem, fields[1]);

        Statvfs svfs  = { };
        ulong maxfile = 0;

        if (_statvfs(mountpoint.zstr_tcopy(), &svfs) == 0) maxfile = svfs.name_max;

        parts.push(
            {
                .device = linsys::unescape_mount_field(allocator, fields[0]),
                .mountpoint = linsys::unescape_mount_field(allocator, fields[1]),
                .filesystem = linsys::unescape_mount_field(allocator, fields[2]),
                .options = linsys::unescape_mount_field(allocator, fields[3]),
                .maxfile = maxfile,
            }
        );
    }

    if (libc::ferror(file.file) != 0) return linsys::IO_ERROR~;

    DiskPartition[] output = parts.to_array(allocator);
    transferred = true;
    return output;
}

<*
 Free each element and the backing slice.
 @param allocator : `Allocator used to create the value.`
*>
fn void DiskPartition[].free(self, Allocator allocator) => linsys::free_slice(self, allocator);

<*
 Release the fields owned by this DiskPartition value.
 @param allocator : `Allocator used to create the value.`
*>
fn void DiskPartition.free(self, Allocator allocator) => linsys::free_fields(self, allocator);

<*
 Read filesystem capacity in bytes and percent used for a path. Free space excludes blocks
 reserved for privileged users.
 @param path : `Path on the filesystem to inspect.`
 @return `DiskUsage, or a fault.`
 @require path.len > 0 : "path must not be empty"
*>
fn DiskUsage? usage(String path) => @pool() {
    Statvfs svfs = { };
    if (_statvfs(path.zstr_tcopy(), &svfs) != 0) return linsys::IO_ERROR~;
    return usage_from_statvfs(svfs);
}

fn DiskUsage? usage_from_statvfs(Statvfs svfs) @private {
    ulong block_size = svfs.fragment_size;

    if (block_size == 0 || svfs.blocks_free > svfs.blocks
        || svfs.blocks_available > svfs.blocks_free) return linsys::PARSE_ERROR~;

    ulong total = linsys::checked_mul(svfs.blocks, block_size)!;
    ulong free  = linsys::checked_mul(svfs.blocks_available, block_size)!;
    ulong used  = linsys::checked_mul(svfs.blocks - svfs.blocks_free, block_size)!;

    double usable = (double)used + (double)free;

    return {
        .total = total,
        .used = used,
        .free = free,
        .percent = usable > 0 ? (double)used / usable * 100.0 : 0.0,
    };
}

const int DISKSTATS_MIN_FIELDS = 14; // kernel 2.6+

fn DiskIoCounters? parse_line(Allocator allocator, String[] fields) @private {
    if (fields.len < DISKSTATS_MIN_FIELDS) return linsys::PARSE_ERROR~;
    uint major      = fields[0].to_uint()!;
    uint minor      = fields[1].to_uint()!;
    ulong in_flight = fields[11].to_ulong()!;

    ulong rc  = 0;
    ulong rmc = 0;
    ulong rb  = 0;
    ulong rt  = 0;
    ulong wc  = 0;
    ulong wmc = 0;
    ulong wb  = 0;
    ulong wt  = 0;
    ulong bt  = 0;

    ulong weighted        = 0;
    ulong discard_count   = 0;
    ulong discard_merged  = 0;
    ulong discard_sectors = 0;
    ulong discard_time    = 0;
    ulong flush_count     = 0;
    ulong flush_time      = 0;

    rc = fields[3].to_ulong()!;
    rmc = fields[4].to_ulong()!;
    rb = fields[5].to_ulong()!;
    rt = fields[6].to_ulong()!;
    wc = fields[7].to_ulong()!;
    wmc = fields[8].to_ulong()!;
    wb = fields[9].to_ulong()!;
    wt = fields[10].to_ulong()!;
    bt = fields[12].to_ulong()!;
    weighted = fields[13].to_ulong()!;

    if (fields.len >= 18) {
        discard_count = fields[14].to_ulong()!;
        discard_merged = fields[15].to_ulong()!;
        discard_sectors = fields[16].to_ulong()!;
        discard_time = fields[17].to_ulong()!;
    }

    if (fields.len >= 20) {
        flush_count = fields[18].to_ulong()!;
        flush_time = fields[19].to_ulong()!;
    }

    ulong read_bytes    = linsys::checked_mul(rb, 512)!;
    ulong write_bytes   = linsys::checked_mul(wb, 512)!;
    ulong discard_bytes = linsys::checked_mul(discard_sectors, 512)!;

    return {
        .name = fields[2].copy(allocator),
        .major = major,
        .minor = minor,
        .in_flight = in_flight,
        .read_count = rc,
        .read_merged_count = rmc,
        .read_bytes = read_bytes,
        .read_time = rt,
        .write_count = wc,
        .write_merged_count = wmc,
        .write_bytes = write_bytes,
        .write_time = wt,
        .busy_time = bt,
        .weighted_io_time = weighted,
        .discard_count = discard_count,
        .discard_merged_count = discard_merged,
        .discard_bytes = discard_bytes,
        .discard_time = discard_time,
        .flush_count = flush_count,
        .flush_time = flush_time,
        .discard_valid = fields.len >= 18,
        .flush_valid = fields.len >= 20,
    };
}

fn bool is_physical_disk(String name) @private => @pool() {
    // Physical devices have a hardware device link, stacked/virtual devices do not.
    String base      = string::tformat("/sys/class/block/%s", name);
    String partition = string::tformat("%s/partition", base);
    String device    = string::tformat("%s/device", base);
    return !file::exists(partition) && file::is_dir(device);
}

<*
 Read cumulative device counters. Set physical_only to select whole hardware-backed
 devices when sysfs is accessible.
 @param allocator : `Allocator for the returned data.`
 @param physical_only : `Filter out nonphysical devices when true.`
 @return `DiskIoCounters records owned by the caller, or a fault. Release with free(allocator).`
*>
fn DiskIoCounters[]? io_counters(Allocator allocator, bool physical_only = false) => @pool() {
    File file = file::open("/proc/diskstats", "r")!;
    defer (void)file.close();
    List{DiskIoCounters} disks;
    disks.init(allocator);
    bool transferred = false;

    defer {
        if (!transferred) {
            foreach (disk : disks) {
                disk.free(allocator);
            }
        }
        disks.free();
    }

    while (try line = io::treadline(&file)) {
        if (line.len == 0) continue;
        String[] fields = linsys::split_whitespace(line.trim());

        if (fields.len < DISKSTATS_MIN_FIELDS) {
            linsys::push_error("diskiocounters::line", linsys::PARSE_ERROR);
            continue;
        }

        if (physical_only && !is_physical_disk(fields[2])) {
            continue;
        }

        if (try disk = parse_line(allocator, fields)) {
            disks.push(disk);
        } else {
            linsys::push_error("diskiocounters::line", linsys::PARSE_ERROR);
        }
    }

    if (libc::ferror(file.file) != 0) return linsys::IO_ERROR~;

    DiskIoCounters[] output = disks.to_array(allocator);
    transferred = true;
    return output;
}

<*
 Free each element and the backing slice.
 @param allocator : `Allocator used to create the value.`
*>
fn void DiskIoCounters[].free(self, Allocator allocator) => linsys::free_slice(self, allocator);

<*
 Release the fields owned by this DiskIoCounters value.
 @param allocator : `Allocator used to create the value.`
*>
fn void DiskIoCounters.free(self, Allocator allocator) => linsys::free_fields(self, allocator);

<*
 Read counters for one block device. A missing device yields NOT_FOUND.
 @param allocator : `Allocator for the returned data.`
 @param device : `Block device name as shown in /proc/diskstats, such as sda.`
 @return `DiskIoCounters owned by the caller, or a fault. Release with free(allocator).`
 @require device.len > 0 : "device name must not be empty"
*>
fn DiskIoCounters? io_counters_perdisk(
    Allocator allocator,
    String device,
) => @pool() {
    File file = file::open("/proc/diskstats", "r")!;
    defer (void)file.close();

    while (try line = io::treadline(&file)) {
        if (line.len == 0) continue;
        String[] fields = linsys::split_whitespace(line.trim());
        if (fields.len < DISKSTATS_MIN_FIELDS) {
            linsys::push_error("diskiocounters::line", linsys::PARSE_ERROR);
            continue;
        }

        if (fields[2] != device) continue;
        return parse_line(allocator, fields);
    }

    if (libc::ferror(file.file) != 0) return linsys::IO_ERROR~;

    return linsys::NOT_FOUND~;
}

<*
 Reusable disk counter reader. Close it after the final sample.
*>
struct DiskIoPoller {
    File file;
    List{DiskIoCounters} list;
    DiskIoCounters* current_disk;
    Allocator allocator;
}

<*
 Open a reusable disk counter reader. The caller must call close() when finished.
 @param allocator : `Allocator that must remain valid until close().`
 @return `Open DiskIoPoller ready for polling.`
*>
fn DiskIoPoller? poller(Allocator allocator) {
    File file = file::open("/proc/diskstats", "r")!;

    List{DiskIoCounters} list;
    list.init(allocator);

    return {
        .file = file,
        .list = list,
        .allocator = allocator,
    };
}

<*
 Release the resources held by this poller. Do not poll it again after closing.
*>
fn void DiskIoPoller.close(&self) {
    (void)self.file.close();

    foreach (disk : self.list) {
        disk.free(self.allocator);
    }

    self.list.free();

    if (self.current_disk != null) {
        self.current_disk.free(self.allocator);
        mem::alloc::free(self.allocator, self.current_disk);
        self.current_disk = null;
    }
}

<*
 Pass a DiskIoCounters[] slice to the callback. Treat callback data as borrowed for the duration
 of the call.
 @return `Success or a fault if sampling fails.`
*>
macro void? DiskIoPoller.@poll(&self; @body(dio)) => @pool() {
    List{DiskIoCounters} next;
    next.init(self.allocator);

    bool transferred = false;

    defer {
        if (!transferred) {
            foreach (disk : next) {
                disk.free(self.allocator);
            }
            next.free();
        }
    }

    self.file.seek(0, FROM_START)!;

    while (try line = io::treadline(&self.file)) {
        if (line.len == 0) continue;

        String[] fields = linsys::split_whitespace(line.trim());

        if (try disk = parse_line(self.allocator, fields)) {
            next.push(disk);
        } else {
            linsys::push_error("diskiopoller::line", linsys::PARSE_ERROR);
        }
    }

    if (libc::ferror(self.file.file) != 0) return linsys::IO_ERROR~;

    List{DiskIoCounters} previous = self.list;
    self.list = next;
    transferred = true;

    foreach (disk : previous) {
        disk.free(self.allocator);
    }
    previous.free();

    @body(self.list.array_view());
}

<*
 Pass one DiskIoCounters record for the named device. Treat callback data as borrowed for the
 duration of the call.
 @param device : `Block device name as shown in /proc/diskstats, such as sda.`
 @return `Success or a fault if sampling fails.`
 @require device.len > 0 : "device name must not be empty"
*>
macro void? DiskIoPoller.@poll_perdisk(&self, String device; @body(dio)) => @pool() {
    self.file.seek(0, FROM_START)!;

    while (try line = io::treadline(&self.file)) {
        if (line.len == 0) continue;

        String[] fields = linsys::split_whitespace(line.trim());

        if (fields.len < DISKSTATS_MIN_FIELDS) {
            linsys::push_error("diskiopoller::line", linsys::PARSE_ERROR);
            continue;
        }

        if (fields[2] != device) continue;

        DiskIoCounters next         = parse_line(self.allocator, fields)!;
        DiskIoCounters* replacement = mem::alloc::new(self.allocator, DiskIoCounters);
        *replacement = next;

        DiskIoCounters* previous = self.current_disk;
        self.current_disk = replacement;

        if (previous != null) {
            previous.free(self.allocator);
            mem::alloc::free(self.allocator, previous);
        }

        @body(*self.current_disk);
        return;
    }

    if (libc::ferror(self.file.file) != 0) return linsys::IO_ERROR~;

    return linsys::NOT_FOUND~;
}

<*
 Per-second throughput, operations per second, busy percentage and mean latency in milliseconds.
*>
struct DiskIoRates {
    double read_bytes_per_sec;
    double write_bytes_per_sec;
    double read_iops;
    double write_iops;
    double utilization_percent;
    double avg_read_latency_ms;
    double avg_write_latency_ms;
}

fn bool same_disk(DiskIoCounters a, DiskIoCounters b) @private {
    return a.name == b.name && a.major == b.major && a.minor == b.minor;
}

<*
 Compute bytes per second, operations per second and utilization. Invalid intervals and
 mismatched devices produce zero rates. Counter resets leave affected rates zero and
 record field errors.
 @param previous : `Earlier counter reading.`
 @param current : `Later reading from the same source.`
 @param elapsed_seconds : `Time between readings in seconds.`
 @return `Throughput, latency and utilization for the interval.`
*>
fn DiskIoRates io_rates(DiskIoCounters previous, DiskIoCounters current, double elapsed_seconds) {
    DiskIoRates rates = { };

    if (!linsys::valid_interval(elapsed_seconds) || !same_disk(previous, current)) {
        linsys::push_error("diskrates::sample", linsys::INVALID_ARGUMENT);
        return rates;
    }

    ulong read_bytes, write_bytes, reads, writes, busy_ms, read_ms, write_ms;

    linsys::@try_field(
        read_bytes,
        system::counter_delta(previous.read_bytes, current.read_bytes),
        "diskrates::read_bytes",
        0
    );
    linsys::@try_field(
        write_bytes,
        system::counter_delta(previous.write_bytes, current.write_bytes),
        "diskrates::write_bytes",
        0
    );
    linsys::@try_field(
        reads,
        system::counter_delta(previous.read_count, current.read_count),
        "diskrates::read_count",
        0
    );
    linsys::@try_field(
        writes,
        system::counter_delta(previous.write_count, current.write_count),
        "diskrates::write_count",
        0
    );
    linsys::@try_field(
        busy_ms,
        system::counter_delta(previous.busy_time, current.busy_time),
        "diskrates::busy_time",
        0
    );
    linsys::@try_field(
        read_ms,
        system::counter_delta(previous.read_time, current.read_time),
        "diskrates::read_time",
        0
    );
    linsys::@try_field(
        write_ms,
        system::counter_delta(previous.write_time, current.write_time),
        "diskrates::write_time",
        0
    );

    rates.read_bytes_per_sec = (double)read_bytes / elapsed_seconds;
    rates.write_bytes_per_sec = (double)write_bytes / elapsed_seconds;
    rates.read_iops = (double)reads / elapsed_seconds;
    rates.write_iops = (double)writes / elapsed_seconds;
    rates.utilization_percent = math::min((double)busy_ms / elapsed_seconds / 10.0, 100.0);
    rates.avg_read_latency_ms = reads > 0 ? (double)read_ms / (double)reads : 0.0;
    rates.avg_write_latency_ms = writes > 0 ? (double)write_ms / (double)writes : 0.0;

    return rates;
}

<*
 Compute busy percentage. Invalid intervals or mismatched devices return INVALID_ARGUMENT.
 Decreasing busy time returns COUNTER_RESET.
 @param previous : `Earlier counter reading.`
 @param current : `Later reading from the same source.`
 @param elapsed_seconds : `Time between readings in seconds.`
 @return `Percentage of the interval spent busy, or a fault.`
*>
fn double? io_utilization(DiskIoCounters previous, DiskIoCounters current, double elapsed_seconds) {
    if (!linsys::valid_interval(elapsed_seconds) || !same_disk(previous, current)) {
        return linsys::INVALID_ARGUMENT~;
    }

    if (current.busy_time < previous.busy_time) return linsys::COUNTER_RESET~;

    ulong busy_delta = current.busy_time - previous.busy_time;
    double percent   = (double)busy_delta / (elapsed_seconds * 1000.0) * 100.0;

    return math::min(percent, 100.0);
}

<*
 Mean milliseconds per completed read and write during a sample interval.
*>
struct DiskIoLatency {
    double read_ms;
    double write_ms;
}

<*
 Compute mean read and write latency in milliseconds. Mismatched devices and counter
 resets are reported through field errors; affected deltas are zero.
 @param previous : `Earlier counter reading.`
 @param current : `Later reading from the same source.`
 @return `Mean read and write times in milliseconds.`
*>
fn DiskIoLatency io_latency(DiskIoCounters previous, DiskIoCounters current) {
    DiskIoLatency result = { };

    if (!same_disk(previous, current)) {
        linsys::push_error("disklatency::sample", linsys::INVALID_ARGUMENT);
        return result;
    }

    ulong reads      = 0;
    ulong writes     = 0;
    ulong read_time  = 0;
    ulong write_time = 0;

    linsys::@try_field(
        reads,
        system::counter_delta(previous.read_count, current.read_count),
        "disklatency::read_count",
        0
    );

    linsys::@try_field(
        writes,
        system::counter_delta(previous.write_count, current.write_count),
        "disklatency::write_count",
        0
    );

    linsys::@try_field(
        read_time,
        system::counter_delta(previous.read_time, current.read_time),
        "disklatency::read_time",
        0
    );

    linsys::@try_field(
        write_time,
        system::counter_delta(previous.write_time, current.write_time),
        "disklatency::write_time",
        0
    );

    result.read_ms = reads > 0 ? (double)read_time / (double)reads : 0.0;
    result.write_ms = writes > 0 ? (double)write_time / (double)writes : 0.0;

    return result;
}

<*
 Block device identity, geometry and capacity reported by sysfs.
*>
struct DiskDeviceInfo {
    String name;
    String model;
    String vendor;
    bool rotational;
    ulong logical_block_size;
    ulong physical_block_size;
    ulong size;
}

fn String? read_disk_attribute(Allocator allocator, String path) @private => @pool() {
    File file = file::open(path, "r")!;
    defer (void)file.close();

    String line = io::treadline(&file)!;

    return line.trim().copy(allocator);
}

<*
 Read available block device metadata. Missing attributes can stay empty.
 @param allocator : `Allocator for the returned data.`
 @param device : `Block device name as shown in /proc/diskstats, such as sda.`
 @return `DiskDeviceInfo owned by the caller. Release with free(allocator).`
 @require device.len > 0 : "device name must not be empty"
*>
fn DiskDeviceInfo device_info(Allocator allocator, String device) => @pool() {
    DiskDeviceInfo info = {
        .name = device.copy(allocator),
    };

    String base            = string::tformat("/sys/class/block/%s", device);
    String model_path      = string::tformat("%s/device/model", base);
    String vendor_path     = string::tformat("%s/device/vendor", base);
    String rotational_path = string::tformat("%s/queue/rotational", base);
    String logical_path    = string::tformat("%s/queue/logical_block_size", base);
    String physical_path   = string::tformat("%s/queue/physical_block_size", base);
    String size_path       = string::tformat("%s/size", base);

    info.model = "".copy(allocator);
    info.vendor = "".copy(allocator);

    if (try String value = read_disk_attribute(allocator, model_path)) {
        mem::alloc::free(allocator, info.model);
        info.model = value;
    } else {
        linsys::push_error("diskdevice::model", linsys::IO_ERROR);
    }

    if (try String value = read_disk_attribute(allocator, vendor_path)) {
        mem::alloc::free(allocator, info.vendor);
        info.vendor = value;
    } else {
        linsys::push_error("diskdevice::vendor", linsys::IO_ERROR);
    }

    ulong rotational = 0;
    ulong logical    = 0;
    ulong physical   = 0;
    ulong sectors    = 0;

    linsys::@try_field(
        rotational,
        linsys::read_ulong_file(rotational_path),
        "diskdevice::rotational",
        0
    );

    linsys::@try_field(
        logical,
        linsys::read_ulong_file(logical_path),
        "diskdevice::logical_block_size",
        0
    );

    linsys::@try_field(
        physical,
        linsys::read_ulong_file(physical_path),
        "diskdevice::physical_block_size",
        0
    );

    linsys::@try_field(sectors, linsys::read_ulong_file(size_path), "diskdevice::size", 0);

    info.rotational = rotational != 0;
    info.logical_block_size = logical;
    info.physical_block_size = physical;

    if (sectors <= ulong::max / 512) {
        info.size = sectors * 512;
    } else {
        linsys::push_error("diskdevice::size", linsys::PARSE_ERROR);
    }

    return info;
}

<*
 Release the fields owned by this DiskDeviceInfo value.
 @param allocator : `Allocator used to create the value.`
*>
fn void DiskDeviceInfo.free(self, Allocator allocator) => linsys::free_fields(self, allocator);

<*
 Filesystem inode counts and percentage in use.
*>
struct DiskInodeUsage {
    ulong total;
    ulong used;
    ulong free;
    double percent;
}

<*
 Read filesystem inode counts and utilization.
 @param path : `Path on the filesystem to inspect.`
 @return `DiskInodeUsage, or a fault.`
 @require path.len > 0 : "path must not be empty"
*>
fn DiskInodeUsage? inode_usage(String path) => @pool() {
    Statvfs svfs = { };

    if (_statvfs(path.zstr_tcopy(), &svfs) != 0) {
        return linsys::IO_ERROR~;
    }

    ulong total = svfs.files;
    ulong free  = svfs.files_available;

    if (svfs.files_free > total || free > svfs.files_free) {
        return linsys::PARSE_ERROR~;
    }

    ulong used = total - svfs.files_free;

    double usable = (double)used + (double)free;

    return {
        .total = total,
        .used = used,
        .free = free,
        .percent = usable > 0 ? (double)used / usable * 100.0 : 0.0,
    };
}

<*
 Return the device for the longest matching mount point.
 @param allocator : `Allocator for the returned data.`
 @param target_path : `Absolute path to resolve against the mount table.`
 @return `Mount source in caller-allocated storage, or a fault.`
 @require target_path.len > 0 : "path must not be empty"
*>
fn String? device_for_path(Allocator allocator, String target_path) => @pool() {
    DiskPartition[] parts = partitions(tmem)!;

    String match  = "";
    String device = "";
    usz max_len   = 0;

    foreach (part : parts) {
        if (target_path.starts_with(part.mountpoint)) {
            usz mlen = part.mountpoint.len;

            bool valid_boundary = (target_path.len == mlen) || (part.mountpoint == "/")
                || (target_path[mlen] == '/');

            if (valid_boundary && mlen > max_len) {
                max_len = mlen;
                match = part.mountpoint;
                device = part.device;
            }
        }
    }

    if (max_len > 0) {
        return device.copy(allocator);
    }

    return linsys::NOT_FOUND~;
}

// NOTE: some tests are written by LLM's
fn void test_disk_partitions() @test {
    linsys::@tracker(; Allocator alloc) {
        DiskPartition[]? parts = disk::partitions(alloc, true);
        if (catch parts) return;
        parts.free(alloc);
    };
}

fn void test_diskusage() @test {
    @assert_leak() {
        DiskUsage? d = disk::usage("/");
        if (catch d) return;
    };
}

fn void test_disk_io_counters() @test {
    linsys::@tracker(; Allocator alloc) {
        DiskIoCounters[]? counters = disk::io_counters(alloc);
        if (catch counters) return;
        counters.free(alloc);
    };
}

fn void test_disk_device_info() @test {
    linsys::@tracker(; Allocator alloc) {
        DiskDeviceInfo info = disk::device_info(alloc, "sda");
        info.free(alloc);
    };
}

fn void test_disk_io_poller() @test {
    linsys::@tracker(; Allocator alloc) {
        DiskIoPoller? poller = disk::poller(alloc);
        if (catch poller) return;
        poller.close();
    };
}

fn void test_io_counters() @test {
    linsys::@tracker(; Allocator alloc) {
        DiskIoCounters[]? counters = disk::io_counters(alloc);
        if (catch counters) return;
        counters.free(alloc);
    };
}

fn void test_disk_io_poller_perdisk() @test {
    linsys::@tracker(; Allocator alloc) {
        DiskIoPoller poller = disk::poller(alloc)!!;
        if (catch poller.@poll_perdisk("sda" ; DiskIoCounters dio) {
        }) {
        }
        poller.close();
    };
}

fn void test_disk_parse_line_truncated() @test {
    linsys::@tracker(; Allocator alloc) {
        String short_line = " 8  0 sda".copy(alloc);
        defer mem::alloc::free(alloc, short_line);

        String[] fields = linsys::split_whitespace(short_line);

        DiskIoCounters? result = parse_line(alloc, fields);

        if (catch err = result) {
            assert(err == linsys::PARSE_ERROR);
        } else {
            result.free(alloc);
            assert(false);
        }
    };
}

fn void test_disk_parse_line_overflow_values() @test {
    linsys::@tracker(; Allocator alloc) {
        String overflow_line = " 8  0 sda 0 0 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0".copy(
            alloc
        );
        defer mem::alloc::free(alloc, overflow_line);

        String[] fields = linsys::split_whitespace(overflow_line);

        DiskIoCounters? result = parse_line(alloc, fields);
        if (catch err = result) {
            assert(err == linsys::PARSE_ERROR);
        } else {
            result.free(alloc);
            assert(false);
        }
    };
}

fn void test_unescape_mount_field_edge_cases() @test {
    linsys::@tracker(; Allocator alloc) {
        String raw = "/dev/mapper/vg0-root\\040test\\999\\0".copy(alloc);
        defer mem::alloc::free(alloc, raw);

        String unescaped = linsys::unescape_mount_field(alloc, raw);
        defer mem::alloc::free(alloc, unescaped);

        assert(unescaped.len > 0);
    };
}

fn void test_disk_io_rates_zero_and_backwards_deltas() @test {
    DiskIoCounters prev = { .read_bytes = 5000, .busy_time = 200 };
    DiskIoCounters curr = { .read_bytes = 1000, .busy_time = 100 };

    DiskIoRates rates = io_rates(prev, curr, 1.0);

    assert(rates.read_bytes_per_sec == 0.0 && rates.utilization_percent == 0.0);
}

fn void test_disk_io_utilization_edge_cases() @test {
    DiskIoCounters prev = { .busy_time = 100 };
    DiskIoCounters curr = { .busy_time = 150 };

    double? normal_util = io_utilization(prev, curr, 1.0);
    if (catch normal_util) {
        assert(false);
    } else {
        assert(normal_util == 5.0);
    }

    double? zero_time_util = io_utilization(prev, curr, 0.0);
    if (catch err = zero_time_util) {
        assert(err == linsys::INVALID_ARGUMENT);
    } else {
        assert(false);
    }

    DiskIoCounters curr_reset = { .busy_time = 50 };
    double? reset_util        = io_utilization(prev, curr_reset, 1.0);
    if (catch err = reset_util) {
        assert(err == linsys::COUNTER_RESET);
    } else {
        assert(false);
    }
}

fn void test_disk_io_latency_zero_ops() @test {
    DiskIoCounters prev = {
        .read_count = 10,
        .read_time = 100,
        .write_count = 5,
        .write_time = 50
    };
    DiskIoCounters curr = prev;

    DiskIoLatency latency = io_latency(prev, curr);

    assert(latency.read_ms == 0.0);
    assert(latency.write_ms == 0.0);
}

fn void test_disk_io_counters_perdisk_missing() @test {
    linsys::@tracker(; Allocator alloc) {
        DiskIoCounters? result = io_counters_perdisk(alloc, "nonexistent_fake_device_123");
        if (catch err = result) {
            assert(err == linsys::NOT_FOUND);
        } else {
            result.free(alloc);
            assert(false);
        }
    };
}

fn void test_disk_usage_root_fs() @test {
    DiskUsage? u = usage("/");
    if (catch u) return;

    assert(u.total > 0);
    assert(u.percent >= 0.0 && u.percent <= 100.0);
}

fn void test_disk_inode_usage_root_fs() @test {
    DiskInodeUsage? u = inode_usage("/");
    if (catch u) return;

    assert(u.total > 0);
    assert(u.percent >= 0.0 && u.percent <= 100.0);
}

fn void test_disk_expanded_pseudo_filesystems() @test {
    assert(!is_pseudo_filesystem("overlay"));
    assert(!is_pseudo_filesystem("squashfs"));
    assert(is_pseudo_filesystem("tmpfs"));
    assert(is_pseudo_filesystem("efivarfs"));

    assert(!is_pseudo_filesystem("ext4"));
    assert(!is_pseudo_filesystem("zfs"));
    assert(!is_pseudo_filesystem("vfat"));
}

fn void test_disk_partitions_maxfile_populated() @test {
    linsys::@tracker(; Allocator alloc) {
        DiskPartition[]? parts_opt = partitions(alloc, true);
        if (catch parts_opt) return;
        defer parts_opt.free(alloc);

        bool found_root = false;
        foreach (part : parts_opt) {
            if (part.mountpoint == "/") {
                found_root = true;
                assert(part.maxfile > 0);
            }
        }

        assert(found_root);
    };
}

fn void test_disk_io_counters_physical_only() @test {
    linsys::@tracker(; Allocator alloc) {
        DiskIoCounters[]? all_disks_opt = io_counters(alloc, false);
        if (catch all_disks_opt) return;
        defer all_disks_opt.free(alloc);

        DiskIoCounters[]? physical_opt = io_counters(alloc, true);
        if (catch physical_opt) return;
        defer physical_opt.free(alloc);

        // In almost all Linux environments, `all` (which includes loop devices
        // and partition slices) will be significantly larger than `physical`
        // (which only includes base physical drives like sda/nvme0n1).
        assert(all_disks_opt.len >= physical_opt.len);

        // Ensure no loopback or known partitions snuck into the physical list
        foreach (disk : physical_opt) {
            assert(!disk.name.starts_with("loop"));
            assert(!disk.name.starts_with("ram"));
        }
    };
}

fn void test_disk_device_for_path_boundary() @test {
    linsys::@tracker(; Allocator alloc) {
        String? dev = device_for_path(alloc, "/proc/cpuinfo");
        if (catch dev) return;
        defer mem::alloc::free(alloc, dev);

        assert(dev.len > 0);
    };
}


fn void test_disk_io_rates_from_zero() @test {
    DiskIoCounters a = { .name = "sda", .major = 8 };
    DiskIoCounters b = {
        .name = "sda",
        .major = 8,
        .read_bytes = 1048576,
        .read_count = 4,
        .read_time = 20,
        .write_bytes = 2048,
        .write_count = 2,
        .write_time = 10,
        .busy_time = 250
    };

    DiskIoRates r = io_rates(a, b, 1.0);
    assert(r.read_bytes_per_sec == 1048576.0 && r.write_bytes_per_sec == 2048.0);
    assert(r.read_iops == 4.0 && r.write_iops == 2.0);
    assert(r.avg_read_latency_ms == 5.0 && r.avg_write_latency_ms == 5.0);
    assert(r.utilization_percent == 25.0);
    b.minor = 1;
    assert(io_rates(a, b, 1.0).read_bytes_per_sec == 0.0);
}

fn void test_disk_parse_stats_values() @test {
    @pool() {
        DiskIoCounters disk = parse_line(
            tmem,
            linsys::split_whitespace("8 1 sda1 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17")
        )!!;
        assert(disk.major == 8 && disk.minor == 1 && disk.in_flight == 9);
        assert(disk.read_bytes == 1536 && disk.write_bytes == 3584);
        assert(disk.discard_valid && disk.flush_valid);
        assert(disk.discard_bytes == 7168 && disk.flush_count == 16);
    };
}

fn void test_disk_usage_reserved_blocks() @test {
    DiskUsage d = usage_from_statvfs(
        { .fragment_size = 4096, .blocks = 100, .blocks_free = 40, .blocks_available = 30 }
    )!!;
    assert(d.total == 409600 && d.used == 245760 && d.free == 122880);
    assert(d.percent > 66.6 && d.percent < 66.7);
}
