module linsys::sensors;
import linsys @public;
import std::io;
import std::collections::list;
import std::math;

<*
 Temperature reading and thresholds in degrees Celsius. Check critical_valid before
 interpreting the critical threshold.
*>
struct SensorTemperature {
    String name;
    double current;
    double critical;
    bool critical_valid;
}

<*
 Fan identifier and current speed in revolutions per minute.
*>
struct SensorFan {
    String name;
    int current;
}

<*
 Battery charge, status, energy in Wh, power in W and estimated seconds remaining.
 secs_left is -1 when no estimate is available. Check the validity flags before
 interpreting optional fields.
*>
struct SensorBattery {
    String name;
    double percent;
    BatteryStatus status;
    double energy_now;
    double energy_full;
    double power_now;
    long secs_left;
    bool power_plugged;
    bool percent_valid;
    bool energy_now_valid;
    bool energy_full_valid;
    bool power_now_valid;
    bool power_plugged_valid;
}

<*
 Charging state reported by the power supply.
*>
enum BatteryStatus {
    UNKNOWN,
    CHARGING,
    DISCHARGING,
    FULL,
    NOT_CHARGING,
}

struct SensorPath @private {
    String input;
    String crit;
    String name;
}

fn BatteryStatus battery_status(String s) @private {
    switch (s.trim()) {
        case "Charging":
            return BatteryStatus.CHARGING;

        case "Discharging":
            return BatteryStatus.DISCHARGING;

        case "Full":
            return BatteryStatus.FULL;

        case "Not charging":
            return BatteryStatus.NOT_CHARGING;

        default:
            return BatteryStatus.UNKNOWN;
    }
}

fn String? read_sensor_text(Allocator allocator, String path) @private => @pool() {
    File file = file::open(path, "r")!;
    defer (void)file.close();

    return io::treadline(&file)!.trim().copy(allocator);
}

fn long? read_sensor_long(String path) @private => @pool() {
    return read_sensor_text(tmem, path)!.to_long();
}

fn PathList? sensor_entries(Allocator allocator, String root) @private {
    PathList? entries = io::path::ls(allocator, (Path)root);

    if (catch err = entries) {
        if (err == io::FILE_NOT_DIR || err == io::FILE_NOT_FOUND) {
            PathList empty;
            empty.init(allocator);
            return empty;
        }
        return err~;
    }
    return entries;
}

fn String? channel_name(String file, String prefix, String suffix) @private {
    if (!file.starts_with(prefix) || !file.ends_with(suffix)) return linsys::NOT_FOUND~;

    String channel = file.strip_suffix(suffix);
    if (channel.len <= prefix.len) return linsys::PARSE_ERROR~;

    uint id = channel[prefix.len..].to_uint()!;
    if (id == 0) return linsys::PARSE_ERROR~;
    return channel;
}

fn void? parse_sensor_temperatures(
    Allocator allocator,
    SensorPath[] paths,
    List{SensorTemperature}* out
) @private => @pool() {
    foreach (p : paths) {
        long? raw = read_sensor_long(p.input);
        if (catch err = raw) {
            linsys::push_error("sensor_temperature::input", err);
            continue;
        }

        SensorTemperature temp = {
            .name = p.name.copy(allocator),
            .current = (double)raw / 1000.0,
        };

        if (try long crit = read_sensor_long(p.crit)) {
            temp.critical = (double)crit / 1000.0;
            temp.critical_valid = true;
        }

        out.push(temp);
    }
}

fn SensorPath[]? get_sensor_paths(Allocator allocator) @private => @pool() {
    PathList entries = sensor_entries(tmem, "/sys/class/hwmon")!;

    List{SensorPath} paths;
    paths.init(allocator);

    bool transferred = false;

    defer {
        if (!transferred) {
            foreach (p : paths) {
                p.free(allocator);
            }
        }
        paths.free();
    }

    foreach (entry : entries) {
        String hwmon = entry.file_tbasename()!;
        String base  = string::tformat("/sys/class/hwmon/%s", hwmon);

        String name_path = string::tformat("%s/name", base);

        String sensor_name = hwmon;

        if (try File nf = file::open(name_path, "r")) {
            if (try String line = io::treadline(&nf)) {
                sensor_name = line.trim();
            }
            (void)nf.close();
        }

        foreach (attr : sensor_entries(tmem, base)!) {
            String file     = attr.file_tbasename()!;
            String? channel = channel_name(file, "temp", "_input");
            if (catch channel) continue;

            String label = read_sensor_text(
                tmem,
                string::tformat("%s/%s_label", base, channel)
            ) ?? channel;

            paths.push(
                {
                    .input = string::format(allocator, "%s/%s", base, file),
                    .crit = string::format(allocator, "%s/%s_crit", base, channel),
                    .name = string::format(allocator, "%s-%s", sensor_name, label),
                }
            );
        }
    }

    SensorPath[] result = paths.to_array(allocator);
    transferred = true;
    return result;
}

fn void SensorPath[].free(self, Allocator allocator) {
    foreach (p : self) {
        p.free(allocator);
    }
    mem::alloc::free(allocator, self);
}
fn void SensorPath.free(self, Allocator allocator) => linsys::free_fields(self, allocator);

<*
 Read temperature sensors in degrees Celsius.
 @param allocator : `Allocator for the returned data.`
 @return `SensorTemperature records owned by the caller, or a fault. Release with free(allocator).`
*>
fn SensorTemperature[]? temperatures(Allocator allocator) => @pool() {
    SensorPath[] paths = get_sensor_paths(allocator)!;
    defer paths.free(allocator);

    List{SensorTemperature} out;
    out.init(allocator);

    bool transferred = false;

    defer {
        if (!transferred) {
            foreach (temp : out) {
                temp.free(allocator);
            }
        }
        out.free();
    }

    parse_sensor_temperatures(allocator, paths, &out)!;

    SensorTemperature[] result = out.to_array(allocator);
    transferred = true;
    return result;
}

<*
 Free each element and the backing slice.
 @param allocator : `Allocator used to create the value.`
*>
fn void SensorTemperature[].free(self, Allocator allocator) => linsys::free_slice(self, allocator);

<*
 Release the fields owned by this SensorTemperature value.
 @param allocator : `Allocator used to create the value.`
*>
fn void SensorTemperature.free(self, Allocator allocator) => linsys::free_fields(self, allocator);

<*
 Reusable temperature reader. Close it after the final sample.
*>
struct SensorPoller {
    SensorPath[] paths;
    List{SensorTemperature} list;
    Allocator allocator;
}

<*
 Open a temperature reader. The caller must call close() when finished.
 @param allocator : `Allocator that must remain valid until close().`
 @return `Open SensorPoller ready for polling.`
*>
fn SensorPoller? sensor_poller(Allocator allocator) {
    SensorPath[] paths = get_sensor_paths(allocator)!;

    List{SensorTemperature} list;
    list.init(allocator);

    return {
        .paths = paths,
        .list = list,
        .allocator = allocator,
    };
}

<*
 Refresh the temperature sensor inventory to account for hardware changes.
 @return `Success or a fault if discovery fails.`
*>
fn void? SensorPoller.refresh(&self) {
    SensorPath[] paths = get_sensor_paths(self.allocator)!;
    self.paths.free(self.allocator);
    self.paths = paths;
}

<*
 Pass SensorTemperature[] to the callback. Treat callback data as borrowed for the duration of
 the call.
 @return `Success or a fault if sampling fails.`
*>
macro void? SensorPoller.@poll(&self; @body(st)) => @pool() {
    List{SensorTemperature} next;
    next.init(self.allocator);

    bool transferred = false;

    defer {
        if (!transferred) {
            foreach (temp : next) {
                temp.free(self.allocator);
            }
            next.free();
        }
    }

    self.refresh()!;
    parse_sensor_temperatures(self.allocator, self.paths, &next)!;

    List{SensorTemperature} previous = self.list;
    self.list = next;
    transferred = true;

    foreach (temp : previous) {
        temp.free(self.allocator);
    }
    previous.free();

    @body(self.list.array_view());
}

<*
 Release the resources held by this poller. Do not poll it again after closing.
*>
fn void SensorPoller.close(&self) {
    self.paths.free(self.allocator);

    foreach (temp : self.list) {
        temp.free(self.allocator);
    }

    self.list.free();
}


struct FanPath @private {
    String input;
    String name;
}

fn FanPath[]? find_fan_paths(Allocator allocator) @private => @pool() {
    PathList entries = sensor_entries(tmem, "/sys/class/hwmon")!;

    List{FanPath} paths;
    paths.init(allocator);

    bool transferred = false;

    defer {
        if (!transferred) {
            foreach (p : paths) {
                p.free(allocator);
            }
        }
        paths.free();
    }

    foreach (entry : entries) {
        String hwmon = entry.file_tbasename()!;
        String base  = string::tformat("/sys/class/hwmon/%s", hwmon);

        String sensor_name = hwmon;
        String name_path   = string::tformat("%s/name", base);

        if (try File nf = file::open(name_path, "r")) {
            if (try String line = io::treadline(&nf)) {
                sensor_name = line.trim();
            }
            (void)nf.close();
        }

        foreach (attr : sensor_entries(tmem, base)!) {
            String file     = attr.file_tbasename()!;
            String? channel = channel_name(file, "fan", "_input");
            if (catch channel) continue;

            String label = read_sensor_text(
                tmem,
                string::tformat("%s/%s_label", base, channel)
            ) ?? channel;

            paths.push(
                {
                    .input = string::format(allocator, "%s/%s", base, file),
                    .name = string::format(allocator, "%s-%s", sensor_name, label),
                }
            );
        }
    }

    FanPath[] result = paths.to_array(allocator);
    transferred = true;
    return result;
}

fn void? parse_sensor_fans(
    Allocator allocator,
    FanPath[] paths,
    List{SensorFan}* out,
    bool copy_names
) @private {
    foreach (p : paths) {
        ulong? raw = linsys::read_ulong_file(p.input);

        if (catch raw) {
            linsys::push_error("sensor_fans::input", linsys::IO_ERROR);
            continue;
        }

        if (raw > int::max) {
            linsys::push_error("sensor_fans::overflow", linsys::PARSE_ERROR);
            continue;
        }

        out.push(
            {
                .name = copy_names ? p.name.copy(allocator) : p.name,
                .current = (int)raw,
            }
        );
    }
}


fn void FanPath[].free(self, Allocator allocator) => linsys::free_slice(self, allocator);
fn void FanPath.free(self, Allocator allocator) => linsys::free_fields(self, allocator);

<*
 Read fan speeds in RPM.
 @param allocator : `Allocator for the returned data.`
 @return `SensorFan records owned by the caller, or a fault. Release with free(allocator).`
*>
fn SensorFan[]? fans(Allocator allocator) => @pool() {
    FanPath[] paths = find_fan_paths(allocator)!;
    defer paths.free(allocator);

    List{SensorFan} out;
    out.init(allocator);

    bool transferred = false;

    defer {
        if (!transferred) {
            foreach (fan : out) {
                fan.free(allocator);
            }
        }
        out.free();
    }

    parse_sensor_fans(allocator, paths, &out, true)!;

    SensorFan[] result = out.to_array(allocator);
    transferred = true;
    return result;
}

<*
 Free each element and the backing slice.
 @param allocator : `Allocator used to create the value.`
*>
fn void SensorFan[].free(self, Allocator allocator) => linsys::free_slice(self, allocator);

<*
 Release the fields owned by this SensorFan value.
 @param allocator : `Allocator used to create the value.`
*>
fn void SensorFan.free(self, Allocator allocator) => linsys::free_fields(self, allocator);

<*
 Reusable fan speed reader. Close it after the final sample.
*>
struct FanPoller {
    FanPath[] paths;
    List{SensorFan} list;
    Allocator allocator;
}

<*
 Open a fan speed reader. The caller must call close() when finished.
 @param allocator : `Allocator that must remain valid until close().`
 @return `Open FanPoller ready for polling.`
*>
fn FanPoller? fan_poller(Allocator allocator) {
    FanPath[] paths = find_fan_paths(allocator)!;

    List{SensorFan} list;
    list.init(allocator, 8);

    return {
        .paths = paths,
        .list = list,
        .allocator = allocator,
    };
}

<*
 Release the resources held by this poller. Do not poll it again after closing.
*>
fn void FanPoller.close(&self) {
    self.paths.free(self.allocator);
    foreach (fan : self.list) {
        fan.free(self.allocator);
    }
    self.list.free();
}


<*
 Refresh the fan inventory to account for hardware changes.
 @return `Success or a fault if discovery fails.`
*>
fn void? FanPoller.refresh(&self) {
    FanPath[] paths = find_fan_paths(self.allocator)!;
    self.paths.free(self.allocator);
    self.paths = paths;
}

<*
 Pass SensorFan[] to the callback. Treat callback data as borrowed for the duration of the call.
 @return `Success or a fault if sampling fails.`
*>
macro void? FanPoller.@poll(&self; @body(fp)) => @pool() {
    List{SensorFan} next;
    next.init(self.allocator);

    bool transferred = false;
    defer {
        if (!transferred) {
            foreach (fan : next) fan.free(self.allocator);
            next.free();
        }
    }

    self.refresh()!;
    parse_sensor_fans(self.allocator, self.paths, &next, true)!;

    List{SensorFan} previous = self.list;
    self.list = next;
    transferred = true;

    foreach (fan : previous) fan.free(self.allocator);
    previous.free();

    @body(self.list.array_view());
}

<*
 Read charge percentages, status and available energy data.
 @param allocator : `Allocator for the returned data.`
 @return `SensorBattery records owned by the caller, or a fault. Release with free(allocator).`
*>
fn SensorBattery[]? batteries(Allocator allocator) => @pool() {
    return batteries_from(allocator, "/sys/class/power_supply");
}

fn SensorBattery[]? batteries_from(Allocator allocator, String root) @private => @pool() {
    PathList entries = sensor_entries(tmem, root)!;

    List{SensorBattery} bats;
    bats.init(allocator);
    bool transferred = false;

    defer {
        if (!transferred) foreach (bat : bats) bat.free(allocator);
        bats.free();
    }

    bool plugged       = false;
    bool plugged_valid = false;

    foreach (entry : entries) {
        String base = string::tformat("%s/%s", root, entry.file_tbasename()!);
        String type = read_sensor_text(tmem, string::tformat("%s/type", base)) ?? "";
        if (type == "" || type == "Battery") continue;

        if (try ulong online = linsys::read_ulong_file(string::tformat("%s/online", base))) {
            if (online <= 1) {
                plugged_valid = true;
                plugged |= online == 1;
            }
        }
    }

    foreach (entry : entries) {
        String name = entry.file_tbasename()!;
        String base = string::tformat("%s/%s", root, name);
        String type = read_sensor_text(tmem, string::tformat("%s/type", base)) ?? "";
        if (type != "Battery") continue;
        if (try ulong present = linsys::read_ulong_file(string::tformat("%s/present", base))) {
            if (present == 0) continue;
        }

        SensorBattery bat = battery_info(base);
        bat.name = name.copy(allocator);
        bat.power_plugged = plugged;
        bat.power_plugged_valid = plugged_valid;

        if (!plugged_valid && bat.status == BatteryStatus.CHARGING) {
            bat.power_plugged = true;
            bat.power_plugged_valid = true;
        }

        bats.push(bat);
    }

    SensorBattery[] result = bats.to_array(allocator);
    transferred = true;
    return result;
}

fn long remaining_seconds(double now, double full, double rate, BatteryStatus status) @private {
    if (!math::is_finite(
        now
    ) || !math::is_finite(
        full
    ) || !math::is_finite(rate) || now < 0.0 || full < 0.0 || rate <= 0.0) return -1;

    double remaining;
    switch (status) {
        case DISCHARGING: remaining = now;
        case CHARGING:    remaining = full > now ? full - now : 0.0;
        default:          return -1;
    }

    double seconds = remaining / rate * 3600.0;
    if (!math::is_finite(seconds) || seconds >= (double)long::max) return -1;
    return (long)seconds;
}

fn SensorBattery battery_info(String base) @private => @pool() {
    SensorBattery bat = { .secs_left = -1 };
    bat.status = battery_status(read_sensor_text(tmem, string::tformat("%s/status", base)) ?? "");

    if (try ulong capacity = linsys::read_ulong_file(string::tformat("%s/capacity", base))) {
        if (capacity <= 100) {
            bat.percent = (double)capacity;
            bat.percent_valid = true;
        }
    }

    ulong? enow    = linsys::read_ulong_file(string::tformat("%s/energy_now", base));
    ulong? efull   = linsys::read_ulong_file(string::tformat("%s/energy_full", base));
    ulong? cnow    = linsys::read_ulong_file(string::tformat("%s/charge_now", base));
    ulong? cfull   = linsys::read_ulong_file(string::tformat("%s/charge_full", base));
    ulong? voltage = linsys::read_ulong_file(string::tformat("%s/voltage_now", base));
    long? power    = read_sensor_long(string::tformat("%s/power_now", base));
    long? current  = read_sensor_long(string::tformat("%s/current_now", base));

    if (try enow) {
        bat.energy_now = (double)enow / 1000000.0;
        bat.energy_now_valid = true;
    } else if (try cnow && try voltage) {
        bat.energy_now = (double)cnow * (double)voltage / 1000000000000.0;
        bat.energy_now_valid = voltage > 0;
    }

    if (try efull) {
        bat.energy_full = (double)efull / 1000000.0;
        bat.energy_full_valid = true;
    } else if (try cfull && try voltage) {
        bat.energy_full = (double)cfull * (double)voltage / 1000000000000.0;
        bat.energy_full_valid = voltage > 0;
    }

    if (try power) {
        bat.power_now = math::abs((double)power) / 1000000.0;
        bat.power_now_valid = true;
    } else if (try current && try voltage) {
        bat.power_now = math::abs((double)current) * (double)voltage / 1000000000000.0;
        bat.power_now_valid = voltage > 0;
    }

    if (!bat.percent_valid) {
        if (try enow && try efull) {
            if (efull > 0 && enow <= efull) {
                bat.percent = (double)enow / (double)efull * 100.0;
                bat.percent_valid = true;
            }
        } else if (try cnow && try cfull) {
            if (cfull > 0 && cnow <= cfull) {
                bat.percent = (double)cnow / (double)cfull * 100.0;
                bat.percent_valid = true;
            }
        }
    }

    //Do not mix charge and energy units or assume a missing numerator is zero
    if (try enow && try power) {
        if (bat.status == BatteryStatus.DISCHARGING) {
            bat.secs_left = remaining_seconds(
                (double)enow,
                0.0,
                math::abs((double)power),
                bat.status
            );
        } else if (try efull) {
            bat.secs_left = remaining_seconds(
                (double)enow,
                (double)efull,
                math::abs((double)power),
                bat.status
            );
        }
    }

    if (bat.secs_left < 0) {
        if (try cnow && try current) {
            if (bat.status == BatteryStatus.DISCHARGING) {
                bat.secs_left = remaining_seconds(
                    (double)cnow,
                    0.0,
                    math::abs((double)current),
                    bat.status
                );
            } else if (try cfull) {
                bat.secs_left = remaining_seconds(
                    (double)cnow,
                    (double)cfull,
                    math::abs((double)current),
                    bat.status
                );
            }
        }
    }

    if (!bat.percent_valid) linsys::push_error("sensor_battery::capacity", linsys::NOT_FOUND);
    if (!bat.energy_now_valid) linsys::push_error("sensor_battery::energy_now", linsys::NOT_FOUND);
    if (!bat.energy_full_valid) linsys::push_error(
        "sensor_battery::energy_full",
        linsys::NOT_FOUND
    );
    if (!bat.power_now_valid) linsys::push_error("sensor_battery::power_now", linsys::NOT_FOUND);

    return bat;
}

<*
 Free each element and the backing slice.
 @param allocator : `Allocator used to create the value.`
*>
fn void SensorBattery[].free(self, Allocator allocator) => linsys::free_slice(self, allocator);

<*
 Release the fields owned by this SensorBattery value.
 @param allocator : `Allocator used to create the value.`
*>
fn void SensorBattery.free(self, Allocator allocator) => linsys::free_fields(self, allocator);

<*
 Power sensor identifier and path, current reading in watts and energy in microjoules.
 Check power_valid and energy_valid independently. Energy-only samples require
 power_between() to estimate average power.
*>
struct SensorPower {
    String name;
    double current_watts;
    String path;
    ulong energy_uj;
    ulong max_energy_range_uj;
    bool power_valid;
    bool energy_valid;
}

<*
 Read power in watts when available, and energy counter samples from powercap domains.
 An energy-only sample does not represent instantaneous power.
 @param allocator : `Allocator for the returned data.`
 @return `SensorPower records owned by the caller, or a fault. Release with free(allocator).`
*>
fn SensorPower[]? power(Allocator allocator) => @pool() {
    List{SensorPower} out;
    out.init(allocator);
    bool transferred = false;
    defer {
        if (!transferred) foreach (p : out) p.free(allocator);
        out.free();
    }

    foreach (entry : sensor_entries(tmem, "/sys/class/hwmon")!) {
        String hwmon = entry.file_tbasename()!;
        String base  = string::tformat("/sys/class/hwmon/%s", hwmon);
        String name  = read_sensor_text(tmem, string::tformat("%s/name", base)) ?? hwmon;

        foreach (attr : sensor_entries(tmem, base)!) {
            String file     = attr.file_tbasename()!;
            String? channel = channel_name(file, "power", "_input");
            if (catch channel) continue;

            String input = string::tformat("%s/%s", base, file);
            ulong? watts = linsys::read_ulong_file(input);
            if (catch watts) continue;

            out.push(
                {
                    .name = string::format(allocator, "%s-%s", name, channel),
                    .path = input.copy(allocator),
                    .current_watts = (double)watts / 1000000.0,
                    .power_valid = true,
                }
            );
        }
    }

    // powercap class exposes symlinks for zones and subzones.
    foreach (entry : sensor_entries(tmem, "/sys/class/powercap")!) {
        String id   = entry.file_tbasename()!;
        String base = string::tformat("/sys/class/powercap/%s", id);
        if (try SensorPower sample = powercap_sample(allocator, base, id)) {
            out.push(sample);
        }
    }

    SensorPower[] result = out.to_array(allocator);
    transferred = true;
    return result;
}

fn SensorPower? powercap_sample(Allocator allocator, String base, String id) @private => @pool() {
    SensorPower sample = { };

    if (try ulong energy = linsys::read_ulong_file(string::tformat("%s/energy_uj", base))) {
        sample.energy_uj = energy;
        sample.energy_valid = true;
        sample.max_energy_range_uj = linsys::read_ulong_file(
            string::tformat("%s/max_energy_range_uj", base)
        ) ?? 0;
    }

    if (try ulong power = linsys::read_ulong_file(string::tformat("%s/power_uw", base))) {
        sample.current_watts = (double)power / 1000000.0;
        sample.power_valid = true;
    }

    if (!sample.energy_valid && !sample.power_valid) return linsys::NOT_FOUND~;

    sample.name = (read_sensor_text(tmem, string::tformat("%s/name", base)) ?? id).copy(allocator);
    sample.path = base.copy(allocator);
    return sample;
}

<*
 Compute average watts from two energy samples of the same sensor. Supports a single
 counter wrap when the range is known; sample frequently enough to avoid multiple wraps.
 @param previous : `Earlier energy sample.`
 @param current : `Later energy sample of the same sensor.`
 @param elapsed_seconds : `Positive finite time between readings in seconds.`
 @return `Average watts, or a fault if the samples cannot be compared.`
*>
fn double? power_between(SensorPower previous, SensorPower current, double elapsed_seconds) {
    if (!linsys::valid_interval(
        elapsed_seconds
    ) || previous.path
        != current.path || previous.name != current.name) return linsys::INVALID_ARGUMENT~;
    if (!previous.energy_valid || !current.energy_valid) return linsys::NOT_SUPPORTED~;
    if (previous.max_energy_range_uj != current.max_energy_range_uj) {
        return linsys::COUNTER_RESET~;
    }

    ulong max = current.max_energy_range_uj;
    if (max > 0 && (previous.energy_uj > max || current.energy_uj > max)) {
        return linsys::PARSE_ERROR~;
    }

    ulong delta;
    if (current.energy_uj >= previous.energy_uj) {
        delta = current.energy_uj - previous.energy_uj;
    } else {
        if (max == 0) return linsys::COUNTER_RESET~;
        delta = max - previous.energy_uj + current.energy_uj;
    }

    return (double)delta / elapsed_seconds / 1000000.0;
}

<*
 Free each element and the backing slice.
 @param allocator : `Allocator used to create the value.`
*>
fn void SensorPower[].free(self, Allocator allocator) => linsys::free_slice(self, allocator);

<*
 Release the fields owned by this SensorPower value.
 @param allocator : `Allocator used to create the value.`
*>
fn void SensorPower.free(self, Allocator allocator) => linsys::free_fields(self, allocator);


// tests
fn void test_sensor_temperatures() @test {
    linsys::@tracker(; Allocator alloc) {
        SensorTemperature[]? temps_opt = temperatures(alloc);
        if (catch err = temps_opt) return;
        defer temps_opt.free(alloc);

        foreach (temp : temps_opt) {
            assert(temp.name.len > 0);
            assert(math::is_finite(temp.current));
            if (temp.critical_valid) assert(math::is_finite(temp.critical));
        }
    };
}

fn void test_sensor_batteries() @test {
    linsys::@tracker(; Allocator alloc) {
        SensorBattery[]? bats_opt = batteries(alloc);
        if (catch err = bats_opt) return;

        SensorBattery[] bats = bats_opt;
        defer bats.free(alloc);

        foreach (bat : bats) {
            assert(bat.percent >= 0.0 && bat.percent <= 100.0);
            assert(bat.secs_left >= -1);
        }
    };
}

fn void test_sensor_power_wattage() @test {
    linsys::@tracker(; Allocator alloc) {
        SensorPower[]? power_opt = power(alloc);
        if (catch err = power_opt) return;

        SensorPower[] pwr = power_opt;
        defer pwr.free(alloc);

        foreach (p : pwr) {
            assert(p.power_valid || p.energy_valid);
            if (p.power_valid) assert(p.current_watts >= 0.0);
        }
    };
}

fn void test_sensor_fan() @test {
    linsys::@tracker(; Allocator alloc) {
        SensorFan[]? fans = sensors::fans(alloc);
        if (catch fans) return;
        fans.free(alloc);
    };
}


fn void test_fan_poller() @test {
    linsys::@tracker(; Allocator alloc) {
        FanPoller poller = sensors::fan_poller(alloc)!!;

        for (int i = 0; i < 100; i++) {
            poller.@poll(; SensorFan[] sf) {
                foreach (fan : sf) assert(fan.current >= 0);
            }!!;
        }

        poller.close();
    };
}


fn void test_sensor_channel_name() @test {
    assert(channel_name("temp97_input", "temp", "_input")!! == "temp97");
    assert(channel_name("fan64_input", "fan", "_input")!! == "fan64");
}

fn void test_sensor_battery_remaining_seconds() @test {
    assert(remaining_seconds(20.0, 40.0, 10.0, BatteryStatus.DISCHARGING) == 7200);
    assert(remaining_seconds(20.0, 40.0, 10.0, BatteryStatus.CHARGING) == 7200);
    assert(remaining_seconds(50.0, 40.0, 10.0, BatteryStatus.CHARGING) == 0);
    assert(remaining_seconds(20.0, 40.0, 0.0, BatteryStatus.CHARGING) == -1);
}

fn void test_sensor_power_energy_wrap() @test {
    SensorPower a = {
        .path = "/rapl",
        .energy_valid = true,
        .energy_uj = 9000000,
        .max_energy_range_uj = 10000000
    };

    SensorPower b = a;

    b.energy_uj = 1000000;
    assert(power_between(a, b, 2.0)!! == 1.0);
    b.energy_uj = 9500000;
    assert(power_between(a, b, 1.0)!! == 0.5);
}

fn void test_sensor_battery_charge_fixture() @test {
    linsys::@tracker(; Allocator alloc) {
        SensorBattery[] bats = batteries_from(alloc, "test/fixtures/power_supply")!!;
        defer bats.free(alloc);

        assert(bats.len == 1);
        SensorBattery bat = bats[0];
        assert(bat.percent_valid && bat.percent == 50.0);
        assert(bat.energy_now_valid && bat.energy_now == 24.0);
        assert(bat.energy_full_valid && bat.energy_full == 48.0);
        assert(bat.power_now_valid && bat.power_now == 12.0);
        assert(bat.secs_left == 7200);
        assert(bat.power_plugged_valid && !bat.power_plugged);
    };
}

fn void test_sensor_energy_only_fixture() @test {
    linsys::@tracker(; Allocator alloc) {
        SensorPower p = powercap_sample(alloc, "test/fixtures/rapl", "rapl")!!;
        defer p.free(alloc);

        assert(p.name == "package-0");
        assert(p.energy_valid && p.energy_uj == 1500000);
        assert(p.max_energy_range_uj == 10000000);
        assert(!p.power_valid);
    };
}
