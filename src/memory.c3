module linsys::memory;
import linsys @public;
import std::io;
import libc;

<*
 System memory sizes in bytes, utilization percentage and huge page counts.
*>
struct VirtualMemory {
    ulong total;
    ulong available;
    ulong used;
    ulong free;
    double percent;

    ulong active;
    ulong inactive;
    ulong buffers;
    ulong cached;
    ulong shared;
    ulong slab;
    ulong reclaimable;
    ulong swap_cached;
    ulong dirty;
    ulong writeback;
    ulong mapped;
    ulong page_tables;
    ulong committed;
    ulong commit_limit;

    ulong active_anon;
    ulong inactive_anon;
    ulong active_file;
    ulong inactive_file;
    ulong unevictable;
    ulong mlocked;
    ulong sreclaimable;
    ulong sunreclaim;
    ulong anon_pages;
    ulong kernel_stack;
    ulong vmalloc_used;
    ulong hardware_corrupted;

    ulong hugepages_total;
    ulong hugepages_free;
    ulong hugepages_reserved;
    ulong hugepages_surplus;

    ulong hugepage_size;
}

<*
 Swap capacity and usage in bytes, utilization percentage and virtual memory activity.
*>
struct SwapMemory {
    ulong total;
    ulong used;
    ulong free;
    double percent;

    ulong sin;
    ulong sout;

    ulong oom_kill;
    ulong pgfault;
    ulong pgmajfault;
}

<*
 RAM and swap readings collected during a single poll.
*>
struct MemoryStats {
    VirtualMemory virtual;
    SwapMemory swap;
}

<*
 Reusable RAM and swap reader. Close it after the final sample.
*>
struct MemoryPoller {
    File meminfo;
    File vmstat;
    Allocator allocator;
    MemoryStats current;
}

fn ulong? kb_to_bytes(ulong value) @private {
    if (value > ulong::max / 1024) {
        return linsys::PARSE_ERROR~;
    }
    return value * 1024;
}

fn ulong? pages_to_bytes(ulong pages, ulong page_size) @private {
    if (page_size == 0 || pages > ulong::max / page_size) {
        return linsys::PARSE_ERROR~;
    }
    return pages * page_size;
}

fn VirtualMemory? parse_virtual_memory(File* file) @private => @pool() {
    VirtualMemory vm = { };

    bool found_total     = false;
    bool found_available = false;
    bool found_free      = false;

    while (try line = io::treadline(file)) {
        if (line.len == 0) continue;

        sz? colon = line.index_of_char(':');
        if (catch colon) {
            linsys::push_error("virtualmemory::line", linsys::PARSE_ERROR);
            continue;
        }

        String key   = line[:colon].trim();
        String value = line[colon + 1..].trim();

        bool is_count = false;

        switch (key) {
            case "HugePages_Total":
            case "HugePages_Free":
            case "HugePages_Rsvd":
            case "HugePages_Surp":
                is_count = true;

            case "MemTotal":
            case "MemAvailable":
            case "MemFree":
            case "Active":
            case "Inactive":
            case "Buffers":
            case "Cached":
            case "SReclaimable":
            case "Shmem":
            case "Slab":
            case "SwapCached":
            case "Dirty":
            case "Writeback":
            case "Mapped":
            case "PageTables":
            case "Committed_AS":
            case "CommitLimit":
            case "Active(anon)":
            case "Inactive(anon)":
            case "Active(file)":
            case "Inactive(file)":
            case "Unevictable":
            case "Mlocked":
            case "SUnreclaim":
            case "AnonPages":
            case "KernelStack":
            case "VmallocUsed":
            case "HardwareCorrupted":
            case "Hugepagesize":
                value = value.strip_suffix(" kB").trim();

            default:
                continue;
        }

        ulong? raw = value.to_ulong();
        if (catch err = raw) {
            linsys::push_error(key, err);
            if (key == "MemTotal" || key == "MemAvailable" || key == "MemFree") return err~;
            continue;
        }

        ulong? bytes = is_count ? raw : kb_to_bytes(raw);
        if (catch err = bytes) {
            linsys::push_error(key, err);
            if (key == "MemTotal" || key == "MemAvailable" || key == "MemFree") return err~;
            continue;
        }

        ulong v = bytes;

        switch (key) {
            case "MemTotal":
                vm.total = v;
                found_total = true;

            case "MemAvailable":
                vm.available = v;
                found_available = true;

            case "MemFree":
                vm.free = v;
                found_free = true;

            case "Active":   vm.active = v;
            case "Inactive": vm.inactive = v;
            case "Buffers":  vm.buffers = v;
            case "Cached":   vm.cached = v;
            case "SReclaimable":
                vm.reclaimable = v;
                vm.sreclaimable = v;
            case "Shmem":        vm.shared = v;
            case "Slab":         vm.slab = v;
            case "SwapCached":   vm.swap_cached = v;
            case "Dirty":        vm.dirty = v;
            case "Writeback":    vm.writeback = v;
            case "Mapped":       vm.mapped = v;
            case "PageTables":   vm.page_tables = v;
            case "Committed_AS": vm.committed = v;
            case "CommitLimit":  vm.commit_limit = v;

            case "Active(anon)":   vm.active_anon = v;
            case "Inactive(anon)": vm.inactive_anon = v;
            case "Active(file)":   vm.active_file = v;
            case "Inactive(file)": vm.inactive_file = v;
            case "Unevictable":    vm.unevictable = v;
            case "Mlocked":        vm.mlocked = v;
            case "SUnreclaim":     vm.sunreclaim = v;
            case "AnonPages":      vm.anon_pages = v;
            case "KernelStack":    vm.kernel_stack = v;
            case "VmallocUsed":    vm.vmalloc_used = v;
            case "HardwareCorrupted":
                vm.hardware_corrupted = v;

            case "HugePages_Total":
                vm.hugepages_total = v;
            case "HugePages_Free":
                vm.hugepages_free = v;
            case "HugePages_Rsvd":
                vm.hugepages_reserved = v;
            case "HugePages_Surp":
                vm.hugepages_surplus = v;
            case "Hugepagesize":
                vm.hugepage_size = v;
        }
    }
    if (libc::ferror(file.file) != 0) return linsys::IO_ERROR~;

    if (!found_total || vm.total == 0 || !found_free || vm.free > vm.total) {
        return linsys::PARSE_ERROR~;
    }

    return finish_virtual_memory(vm, found_available);
}

fn VirtualMemory? finish_virtual_memory(VirtualMemory vm, bool found_available) @private {
    // Older kernels lack MemAvailable. Use a bounded estimate in that case
    if (!found_available) {
        ulong cache = linsys::checked_add(vm.cached, vm.reclaimable)!;
        cache = cache > vm.shared ? cache - vm.shared : 0;

        ulong available = linsys::checked_add(vm.free, vm.buffers)!;
        available = linsys::checked_add(available, cache)!;
        vm.available = available > vm.total ? vm.total : available;
    }

    if (vm.total == 0 || vm.available > vm.total) return linsys::PARSE_ERROR~;

    vm.used = vm.total - vm.available;
    vm.percent = (double)vm.used / (double)vm.total * 100.0;

    return vm;
}

fn SwapMemory? parse_swap_memory(File* meminfo, File* vmstat) @private => @pool() {
    SwapMemory sm = { };

    bool found_total = false;
    bool found_free  = false;

    while (try line = io::treadline(meminfo)) {
        if (line.len == 0) continue;

        sz? colon = line.index_of_char(':');
        if (catch colon) continue;

        String key = line[:colon].trim();

        if (key != "SwapTotal" && key != "SwapFree") {
            continue;
        }

        String value = line[colon + 1..].trim().strip_suffix(" kB").trim();

        ulong raw   = value.to_ulong()!;
        ulong bytes = kb_to_bytes(raw)!;

        switch (key) {
            case "SwapTotal":
                sm.total = bytes;
                found_total = true;

            case "SwapFree":
                sm.free = bytes;
                found_free = true;
        }
    }

    if (libc::ferror(meminfo.file) != 0) return linsys::IO_ERROR~;

    if (!found_total || !found_free || sm.free > sm.total) {
        return linsys::PARSE_ERROR~;
    }

    sm.used = sm.total - sm.free;
    sm.percent = sm.total > 0 ? (double)sm.used / (double)sm.total * 100.0 : 0.0;

    ulong page_size = system::get_page_size()!;

    while (try line = io::treadline(vmstat)) {
        if (line.len == 0) continue;

        String[] fields = linsys::split_whitespace(line);
        if (fields.len < 2) continue;

        String key = fields[0];

        if (key != "pswpin" && key != "pswpout" && key != "oom_kill" && key != "pgfault"
            && key != "pgmajfault") {
            continue;
        }

        ulong raw_val = 0;
        linsys::@try_field(raw_val, fields[1].to_ulong(), "vmevents::raw", 0);

        switch (key) {
            case "pswpin":
                linsys::@try_field(
                    sm.sin,
                    pages_to_bytes(raw_val, page_size),
                    "swapmemory::bytes",
                    0
                );
            case "pswpout":
                linsys::@try_field(
                    sm.sout,
                    pages_to_bytes(raw_val, page_size),
                    "swapmemory::bytes",
                    0
                );
            case "oom_kill":
                sm.oom_kill = raw_val;
            case "pgfault":
                sm.pgfault = raw_val;
            case "pgmajfault":
                sm.pgmajfault = raw_val;
        }
    }

    if (libc::ferror(vmstat.file) != 0) return linsys::IO_ERROR~;

    return sm;
}

<*
 Read RAM statistics. Used bytes equal total minus available. On older kernels without
 MemAvailable, available memory is estimated.
 @return `VirtualMemory, or a fault.`
*>
fn VirtualMemory? virtual_memory() => @pool() {
    File file = file::open("/proc/meminfo", "r")!;
    defer (void)file.close();

    return parse_virtual_memory(&file);
}

<*
 Read swap capacity, usage and activity. No configured swap is a valid zero-capacity result.
 @return `SwapMemory, or a fault.`
*>
fn SwapMemory? swap_memory() => @pool() {
    File meminfo = file::open("/proc/meminfo", "r")!;
    defer (void)meminfo.close();

    File vmstat = file::open("/proc/vmstat", "r")!;
    defer (void)vmstat.close();

    return parse_swap_memory(&meminfo, &vmstat);
}

<*
 Open a reader for repeated memory measurements. The caller must call close() when finished.
 @param allocator : `Allocator that must remain valid until close().`
 @return `Open MemoryPoller ready for polling.`
*>
fn MemoryPoller? poller(Allocator allocator) {
    File meminfo       = file::open("/proc/meminfo", "r")!;
    File? maybe_vmstat = file::open("/proc/vmstat", "r");

    if (catch err = maybe_vmstat) {
        (void)meminfo.close();
        return err~;
    }

    return { .meminfo = meminfo, .vmstat = maybe_vmstat, .allocator = allocator, .current = { } };
}

<*
 Pass VirtualMemory to the callback. Treat callback data as borrowed for the duration of the
 call.
 @return `Success or a fault if sampling fails.`
*>
macro void? MemoryPoller.@poll_virtual(&self; @body(stats)) => @pool() {
    self.meminfo.seek(0, FROM_START)!;

    VirtualMemory stats = parse_virtual_memory(&self.meminfo)!;

    @body(stats);
}

<*
 Pass SwapMemory to the callback. Treat callback data as borrowed for the duration of the call.
 @return `Success or a fault if sampling fails.`
*>
macro void? MemoryPoller.@poll_swap(&self; @body(stats)) => @pool() {
    self.meminfo.seek(0, FROM_START)!;
    self.vmstat.seek(0, FROM_START)!;

    SwapMemory stats = parse_swap_memory(&self.meminfo, &self.vmstat)!;

    @body(stats);
}

<*
 Pass combined MemoryStats to the callback. Treat callback data as borrowed for the duration of
 the call.
 @return `Success or a fault if sampling fails.`
*>
macro void? MemoryPoller.@poll(&self; @body(stats)) => @pool() {
    self.meminfo.seek(0, FROM_START)!;
    self.vmstat.seek(0, FROM_START)!;

    VirtualMemory vm = parse_virtual_memory(&self.meminfo)!;
    self.meminfo.seek(0, FROM_START)!;

    SwapMemory sm = parse_swap_memory(&self.meminfo, &self.vmstat)!;

    self.current = {
        .virtual = vm,
        .swap = sm,
    };

    @body(self.current);
}

<*
 Release the resources held by this poller. Do not poll it again after closing.
*>
fn void MemoryPoller.close(&self) {
    (void)self.meminfo.close();
    (void)self.vmstat.close();
}

<*
 Kernel same-page merging statistics in bytes and count of completed scans.
*>
struct KsmMemory {
    ulong shared_bytes;
    ulong sharing_bytes;
    ulong unshared_bytes;
    ulong volatile_bytes;
    ulong full_scans;
}

// Returns NOT_FOUND if the kernel was compiled without CONFIG_KSM

<*
 Read kernel same-page merging statistics.
 @return `KsmMemory, or a fault.`
*>
fn KsmMemory? ksm_memory() {
    ulong page_size = system::get_page_size()!;
    KsmMemory ksm   = { };

    ulong? shared = linsys::read_ulong_file("/sys/kernel/mm/ksm/pages_shared");
    if (catch err = shared) return linsys::NOT_FOUND~;

    ksm.shared_bytes = pages_to_bytes(shared, page_size)!;

    ulong? sharing = linsys::read_ulong_file("/sys/kernel/mm/ksm/pages_sharing");
    if (catch err = sharing) {
    } else {
        ksm.sharing_bytes = pages_to_bytes(sharing, page_size)!;
    }

    ulong? unshared = linsys::read_ulong_file("/sys/kernel/mm/ksm/pages_unshared");
    if (catch err = unshared) {
    } else {
        ksm.unshared_bytes = pages_to_bytes(unshared, page_size)!;
    }

    ulong? vol = linsys::read_ulong_file("/sys/kernel/mm/ksm/pages_volatile");
    if (catch err = vol) {
    } else {
        ksm.volatile_bytes = pages_to_bytes(vol, page_size)!;
    }

    ulong? scans = linsys::read_ulong_file("/sys/kernel/mm/ksm/full_scans");
    if (catch err = scans) {
    } else {
        ksm.full_scans = scans;
    }

    return ksm;
}

// tests
fn void test_memory_kb_to_bytes_overflow() @test {
    ulong? bytes = kb_to_bytes(ulong::max);

    if (catch err = bytes) {
        assert(err == linsys::PARSE_ERROR);
    } else {
        assert(false);
    }
}

fn void test_memory_virtual_memory() @test {
    linsys::@tracker(; Allocator alloc) {
        VirtualMemory? vm_opt = virtual_memory();
        if (catch err = vm_opt) return;

        assert(vm_opt.total > 0);
        assert(vm_opt.available > 0);

        assert(vm_opt.used <= vm_opt.total);
        assert(vm_opt.percent >= 0.0 && vm_opt.percent <= 100.0);
    };
}

fn void test_memory_swap_memory() @test {
    linsys::@tracker(; Allocator alloc) {
        SwapMemory? sm_opt = swap_memory();
        if (catch err = sm_opt) return;

        assert(sm_opt.percent >= 0.0 && sm_opt.percent <= 100.0);
        assert(sm_opt.used <= sm_opt.total);
    };
}

fn void test_memory_poller() @test {
    linsys::@tracker(; Allocator alloc) {
        MemoryPoller poller = memory::poller(alloc)!!;
        poller.close();
    };
}

fn void test_memory_poller_poll_virtual() @test {
    linsys::@tracker(; Allocator alloc) {
        MemoryPoller poller = memory::poller(alloc)!!;
        poller.@poll_virtual(; vm) {
            assert(vm.total > 0);
        }!!;
        poller.close();
    };
}

fn void test_memory_poller_poll_swap() @test {
    linsys::@tracker(; Allocator alloc) {
        MemoryPoller poller = memory::poller(alloc)!!;
        poller.@poll_swap(; sm) {
            assert(sm.used <= sm.total && sm.free <= sm.total);
            assert(sm.percent >= 0.0 && sm.percent <= 100.0);
        }!!;

        poller.close();
    };
}

fn void test_memory_available_usage() @test {
    VirtualMemory vm = finish_virtual_memory(
        {
            .total = 1000,
            .available = 400,
            .free = 100,
            .buffers = 20,
            .cached = 300,
            .reclaimable = 40,
            .shared = 10
        },
        true
    )!!;

    assert(vm.used == 600 && vm.percent == 60.0);

    vm = finish_virtual_memory(vm, false)!!;
    assert(vm.available == 450 && vm.used == 550);

    vm.available = vm.total + 1;

    if (catch err = finish_virtual_memory(vm, true)) {
        assert(err == linsys::PARSE_ERROR);
    } else {
        assert(false);
    }
}

fn void test_memory_parser_available_fixture() @test {
    @pool() {
        String data = "MemTotal: 1000 kB\nMemFree: 100 kB\nMemAvailable: 400 kB\n"
            "Buffers: 20 kB\nCached: 300 kB\nHugePages_Total: 3\nHugepagesize: 2048 kB\n";

        CFile stream = libc::fmemopen(data.ptr, data.len, "r");
        assert(stream != null);

        File file = file::from_handle(stream);
        defer (void)file.close();

        VirtualMemory vm = parse_virtual_memory(&file)!!;
        assert(vm.total == 1024000 && vm.available == 409600 && vm.used == 614400);
        assert(vm.percent == 60.0 && vm.hugepages_total == 3 && vm.hugepage_size == 2097152);
    };
}

fn void test_swap_parser_zero_fixture() @test {
    @pool() {
        String mem   = "SwapTotal: 0 kB\nSwapFree: 0 kB\n";
        String stats = "pswpin 2\npswpout 3\npgfault 10\npgmajfault 1\n";
        CFile a      = libc::fmemopen(mem.ptr, mem.len, "r");
        CFile b      = libc::fmemopen(stats.ptr, stats.len, "r");

        assert(a != null && b != null);

        File meminfo = file::from_handle(a);
        File vmstat  = file::from_handle(b);
        defer (void)meminfo.close();
        defer (void)vmstat.close();

        SwapMemory sm = parse_swap_memory(&meminfo, &vmstat)!!;
        ulong page    = system::get_page_size()!!;
        assert(sm.total == 0 && sm.used == 0 && sm.free == 0 && sm.percent == 0.0);
        assert(sm.sin == page * 2 && sm.sout == page * 3);
        assert(sm.pgfault == 10 && sm.pgmajfault == 1);
    };
}
