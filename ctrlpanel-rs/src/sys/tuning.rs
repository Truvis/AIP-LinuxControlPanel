// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Common settings: a curated list of the kernel settings people change most (memory, files and
//! limits, network, security, crashes, CPU), each with its value now, the kernel's documented
//! default, what it does and where it is documented. Most are sysctls; a few live in /sys
//! (transparent hugepages, the CPU governor). Changing one is a plan: sysctls through
//! `security::set_sysctl_plan`, /sys files by writing them now and (kept) with a
//! systemd-tmpfiles `w` line at boot.

use crate::engine::{Plan, Step};
use crate::fsys::Root;
use crate::security::{self, Ctx};

/// Where a setting lives.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Source {
    /// A kernel parameter under /proc/sys.
    Sysctl(&'static str),
    /// A /sys file whose content is the value, or its choices with the current one in [brackets].
    /// `cpus` set: the same file in every CPU's directory (the path is cpu0's).
    /// `id` names it in profiles.
    Sysfs {
        /// Its name in profiles and rules (transparent_hugepage, cpu_governor...).
        id: &'static str,
        /// The file (cpu0's when `cpus`).
        path: &'static str,
        /// A separate file listing the values it takes, when the kernel has one.
        choices: Option<&'static str>,
        /// The same file is in every CPU's directory, and all of them are set.
        cpus: bool,
    },
    /// A file in each whole disk's /sys/block/DEV directory (queue/scheduler, queue/read_ahead_kb):
    /// one row per disk, kept at boot by a udev rule, which also covers disks plugged in later.
    Block {
        /// Its name in profiles and rules (io_scheduler, read_ahead_kb).
        id: &'static str,
        /// The file, relative to /sys/block/DEV.
        file: &'static str,
    },
}

/// One setting of the list.
#[derive(Debug)]
pub struct Knob {
    /// The group it is shown under.
    pub category: &'static str,
    /// Its name in words.
    pub name: &'static str,
    /// Where it lives: a sysctl key or a /sys file.
    pub source: Source,
    /// The kernel's own default as documented or in its source (distributions often change it).
    pub default: &'static str,
    /// What upstream systemd's sysctl.d files set instead (50-default.conf, 50-pid-max.conf,
    /// 50-coredump.conf); empty when it leaves the kernel's.
    pub systemd: &'static str,
    /// The values it takes, when it is one of a few.
    pub choices: &'static [&'static str],
    /// What it does, in a line.
    pub about: &'static str,
    /// What the values mean, or when to change it.
    pub values: &'static str,
    /// Where it is documented.
    pub doc: &'static str,
}

/// Kernel docs for the files in /sys/block/DEV/queue (scheduler, read_ahead_kb).
const QUEUE: &str = "https://docs.kernel.org/admin-guide/abi-stable-files.html#abi-file-stable-sysfs-block";
/// Kernel docs for the connection tracking sysctls.
const CONNTRACK: &str = "https://docs.kernel.org/networking/nf_conntrack-sysctl.html";
/// Kernel docs for zswap.
const ZSWAP: &str = "https://docs.kernel.org/admin-guide/mm/zswap.html";
/// Kernel docs for huge pages reserved with nr_hugepages.
const HUGETLB: &str = "https://docs.kernel.org/admin-guide/mm/hugetlbpage.html";
/// Kernel docs for the vm.* sysctls.
const VM: &str = "https://docs.kernel.org/admin-guide/sysctl/vm.html";
/// Kernel docs for the kernel.* sysctls.
const KERNEL: &str = "https://docs.kernel.org/admin-guide/sysctl/kernel.html";
/// Kernel docs for the fs.* sysctls.
const FS: &str = "https://docs.kernel.org/admin-guide/sysctl/fs.html";
/// Kernel docs for the net.core.* sysctls.
const NET: &str = "https://docs.kernel.org/admin-guide/sysctl/net.html";
/// Kernel docs for the net.ipv4.* and net.ipv6.* sysctls.
const IP: &str = "https://docs.kernel.org/networking/ip-sysctl.html";
/// Kernel docs for transparent hugepages (/sys/kernel/mm/transparent_hugepage).
const THP: &str = "https://docs.kernel.org/admin-guide/mm/transhuge.html";
/// Kernel docs for CPU frequency scaling: the governor and the energy preference.
const CPUFREQ: &str = "https://docs.kernel.org/admin-guide/pm/cpufreq.html";
/// The inotify(7) man page, which documents the fs.inotify.* limits.
const INOTIFY: &str = "https://man7.org/linux/man-pages/man7/inotify.7.html";
/// Kernel docs for Yama (kernel.yama.ptrace_scope).
const YAMA: &str = "https://docs.kernel.org/admin-guide/LSM/Yama.html";
/// Kernel docs for the user.* sysctls (limits on namespaces).
const USER: &str = "https://docs.kernel.org/admin-guide/sysctl/user.html";
/// Kernel docs for the ACPI platform profile.
const PLATFORM: &str = "https://docs.kernel.org/userspace-api/sysfs-platform_profile.html";
/// Kernel command-line parameters, where pcie_aspm's policies are documented.
const ASPM: &str = "https://docs.kernel.org/admin-guide/kernel-parameters.html";

/// The settings, in the order shown (by group).
pub const KNOBS: &[Knob] = &[
    // ---- memory
    Knob {
        category: "Memory",
        name: "Swappiness",
        source: Source::Sysctl("vm.swappiness"),
        default: "60",
        systemd: "",
        choices: &[],
        about: "how readily memory is swapped out rather than file cache dropped",
        values: "0 to 200; lower keeps programs in RAM longer (10 is common on desktops and databases)",
        doc: VM,
    },
    Knob {
        category: "Memory",
        name: "Cache pressure",
        source: Source::Sysctl("vm.vfs_cache_pressure"),
        default: "100",
        systemd: "",
        choices: &[],
        about: "how hard the kernel reclaims the directory and inode caches",
        values: "below 100 keeps file names and metadata cached longer; above 100 frees them sooner",
        doc: VM,
    },
    Knob {
        category: "Memory",
        name: "Dirty data limit (%)",
        source: Source::Sysctl("vm.dirty_ratio"),
        default: "20",
        systemd: "",
        choices: &[],
        about: "share of memory that unwritten data may fill before writers must wait",
        values: "percent of available memory; lower means smaller write stalls on slow disks",
        doc: VM,
    },
    Knob {
        category: "Memory",
        name: "Background writeback (%)",
        source: Source::Sysctl("vm.dirty_background_ratio"),
        default: "10",
        systemd: "",
        choices: &[],
        about: "share of memory of unwritten data at which flushing to disk starts",
        values: "percent of available memory; keep it below the dirty data limit",
        doc: VM,
    },
    Knob {
        category: "Memory",
        name: "Overcommit",
        source: Source::Sysctl("vm.overcommit_memory"),
        default: "0",
        systemd: "",
        choices: &["0", "1", "2"],
        about: "whether programs may reserve more memory than exists",
        values: "0 heuristic (refuses obvious overcommits), 1 always allow (Redis asks for it), 2 strict accounting",
        doc: VM,
    },
    Knob {
        category: "Memory",
        name: "Max memory maps",
        source: Source::Sysctl("vm.max_map_count"),
        default: "65530",
        systemd: "",
        choices: &[],
        about: "how many memory areas one process may map",
        values: "raise for Elasticsearch, OpenSearch and many games (262144 to 1048576)",
        doc: VM,
    },
    Knob {
        category: "Memory",
        name: "Panic when out of memory",
        source: Source::Sysctl("vm.panic_on_oom"),
        default: "0",
        systemd: "",
        choices: &["0", "1", "2"],
        about: "whether running out of memory panics the kernel instead of killing a process",
        values: "0 kill a process (the OOM killer), 1 panic unless limited to a cgroup or node, 2 always panic",
        doc: VM,
    },
    Knob {
        category: "Memory",
        name: "Transparent huge pages",
        source: Source::Sysfs { id: "transparent_hugepage", path: "/sys/kernel/mm/transparent_hugepage/enabled", choices: None, cpus: false },
        default: "always (build option)",
        systemd: "",
        choices: &[],
        about: "whether memory is backed by 2 MiB pages automatically",
        values: "always, madvise (only where a program asks), never (some databases ask for never)",
        doc: THP,
    },
    // ---- files and limits
    Knob {
        category: "Limits",
        name: "Open files (system)",
        source: Source::Sysctl("fs.file-max"),
        default: "about 10% of RAM",
        systemd: "",
        choices: &[],
        about: "the most file handles the whole system may have open",
        values: "per-process limits (ulimit -n, LimitNOFILE=) usually bite first",
        doc: FS,
    },
    Knob {
        category: "Limits",
        name: "File watches per user",
        source: Source::Sysctl("fs.inotify.max_user_watches"),
        default: "1% of RAM, 8192 to 1048576",
        systemd: "",
        choices: &[],
        about: "how many files one user's programs may watch for changes",
        values: "raise for IDEs, file sync and build watchers that report \"too many watches\" (524288)",
        doc: INOTIFY,
    },
    Knob {
        category: "Limits",
        name: "Watchers per user",
        source: Source::Sysctl("fs.inotify.max_user_instances"),
        default: "128",
        systemd: "",
        choices: &[],
        about: "how many inotify instances one user may create",
        values: "raise when many programs each watch files (1024)",
        doc: INOTIFY,
    },
    Knob {
        category: "Limits",
        name: "Highest process ID",
        source: Source::Sysctl("kernel.pid_max"),
        default: "32768, or 1024 per CPU",
        systemd: "4194304",
        choices: &[],
        about: "process IDs wrap around after this; also caps how many can exist",
        values: "up to 4194304 on 64-bit systems",
        doc: KERNEL,
    },
    // ---- network
    Knob {
        category: "Network",
        name: "IPv4 forwarding",
        source: Source::Sysctl("net.ipv4.ip_forward"),
        default: "0",
        systemd: "",
        choices: &["0", "1"],
        about: "whether this machine routes IPv4 packets between interfaces",
        values: "1 for routers, VPN servers, NAT and many container setups",
        doc: IP,
    },
    Knob {
        category: "Network",
        name: "IPv6 forwarding",
        source: Source::Sysctl("net.ipv6.conf.all.forwarding"),
        default: "0",
        systemd: "",
        choices: &["0", "1"],
        about: "whether this machine routes IPv6 packets between interfaces",
        values: "1 for routers; it also turns off accepting router advertisements unless accept_ra is 2",
        doc: IP,
    },
    Knob {
        category: "Network",
        name: "TCP congestion control",
        source: Source::Sysctl("net.ipv4.tcp_congestion_control"),
        default: "cubic (build option)",
        systemd: "",
        choices: &[],
        about: "the algorithm TCP uses to pace sending",
        values: "cubic, or bbr (often faster on long or lossy links; load tcp_bbr first); see net.ipv4.tcp_available_congestion_control",
        doc: IP,
    },
    Knob {
        category: "Network",
        name: "Default queueing",
        source: Source::Sysctl("net.core.default_qdisc"),
        default: "pfifo_fast",
        systemd: "fq_codel",
        choices: &["pfifo_fast", "fq_codel", "fq", "cake"],
        about: "the packet queue new network interfaces get",
        values: "fq_codel cuts latency under load; fq is the pair for bbr",
        doc: NET,
    },
    Knob {
        category: "Network",
        name: "Ignore ping",
        source: Source::Sysctl("net.ipv4.icmp_echo_ignore_all"),
        default: "0",
        systemd: "",
        choices: &["0", "1"],
        about: "whether IPv4 ping requests go unanswered",
        values: "1 hides the host from ping, and breaks monitoring that relies on it",
        doc: IP,
    },
    Knob {
        category: "Network",
        name: "IPv6 off",
        source: Source::Sysctl("net.ipv6.conf.all.disable_ipv6"),
        default: "0",
        systemd: "",
        choices: &["0", "1"],
        about: "whether IPv6 is turned off on every interface",
        values: "1 turns it off on every interface and for new ones (writing all sets default too)",
        doc: IP,
    },
    Knob {
        category: "Network",
        name: "SYN cookies",
        source: Source::Sysctl("net.ipv4.tcp_syncookies"),
        default: "1",
        systemd: "",
        choices: &["0", "1", "2"],
        about: "keeps accepting connections during a SYN flood",
        values: "0 off, 1 when the queue overflows, 2 always",
        doc: IP,
    },
    Knob {
        category: "Network",
        name: "Connection backlog",
        source: Source::Sysctl("net.core.somaxconn"),
        default: "4096",
        systemd: "",
        choices: &[],
        about: "the most connections waiting to be accepted on one listening socket",
        values: "busy web and proxy servers raise it",
        doc: NET,
    },
    Knob {
        category: "Network",
        name: "Local port range",
        source: Source::Sysctl("net.ipv4.ip_local_port_range"),
        default: "32768 60999",
        systemd: "",
        choices: &[],
        about: "the ports outgoing connections pick from",
        values: "two numbers, low and high; widen it for hosts making many outgoing connections",
        doc: IP,
    },
    Knob {
        category: "Network",
        name: "TCP Fast Open",
        source: Source::Sysctl("net.ipv4.tcp_fastopen"),
        default: "1",
        systemd: "",
        choices: &["0", "1", "2", "3"],
        about: "sends data in the opening handshake to save a round trip",
        values: "a bitmap: 1 outgoing, 2 incoming, 3 both, 0 off",
        doc: IP,
    },
    // ---- security
    Knob {
        category: "Security",
        name: "Magic SysRq keys",
        source: Source::Sysctl("kernel.sysrq"),
        default: "1 (build option)",
        systemd: "16",
        choices: &[],
        about: "which Alt+SysRq emergency keys work (reboot, sync, kill...)",
        values: "0 none, 1 all, or a sum of functions (16 sync, 32 remount read-only, 128 reboot...)",
        doc: KERNEL,
    },
    Knob {
        category: "Security",
        name: "Restrict dmesg",
        source: Source::Sysctl("kernel.dmesg_restrict"),
        default: "0 (build option)",
        systemd: "",
        choices: &["0", "1"],
        about: "whether only privileged users can read the kernel log",
        values: "1 hides kernel messages (and the addresses in them) from ordinary users",
        doc: KERNEL,
    },
    Knob {
        category: "Security",
        name: "Hide kernel addresses",
        source: Source::Sysctl("kernel.kptr_restrict"),
        default: "0",
        systemd: "",
        choices: &["0", "1", "2"],
        about: "whether kernel pointers in /proc and logs are hidden",
        values: "0 shown (hashed), 1 hidden from users without CAP_SYSLOG, 2 hidden from everyone",
        doc: KERNEL,
    },
    Knob {
        category: "Security",
        name: "ptrace scope",
        source: Source::Sysctl("kernel.yama.ptrace_scope"),
        default: "1",
        systemd: "",
        choices: &["0", "1", "2", "3"],
        about: "who may attach a debugger to (and read the memory of) a process",
        values: "0 any same-user process, 1 only its parents, 2 admins only, 3 nobody (until reboot)",
        doc: YAMA,
    },
    Knob {
        category: "Security",
        name: "Unprivileged BPF",
        source: Source::Sysctl("kernel.unprivileged_bpf_disabled"),
        default: "2 (build option)",
        systemd: "",
        choices: &["0", "1", "2"],
        about: "whether ordinary users may load BPF programs",
        values: "0 allowed, 1 off until reboot, 2 off (an admin can turn it back on)",
        doc: KERNEL,
    },
    Knob {
        category: "Security",
        name: "perf events",
        source: Source::Sysctl("kernel.perf_event_paranoid"),
        default: "2",
        systemd: "",
        choices: &["-1", "0", "1", "2"],
        about: "what ordinary users may measure with perf",
        values: "-1 everything, 0 no raw tracepoints, 1 no CPU-wide events, 2 own programs only",
        doc: KERNEL,
    },
    Knob {
        category: "Security",
        name: "Protected symlinks",
        source: Source::Sysctl("fs.protected_symlinks"),
        default: "0",
        systemd: "1",
        choices: &["0", "1"],
        about: "stops following other users' links in world-writable sticky folders (/tmp)",
        values: "1 on; blocks a classic /tmp link race",
        doc: FS,
    },
    Knob {
        category: "Security",
        name: "Protected hardlinks",
        source: Source::Sysctl("fs.protected_hardlinks"),
        default: "0",
        systemd: "1",
        choices: &["0", "1"],
        about: "stops users hard-linking files they can't read and write",
        values: "1 on",
        doc: FS,
    },
    Knob {
        category: "Security",
        name: "Protected FIFOs",
        source: Source::Sysctl("fs.protected_fifos"),
        default: "0",
        systemd: "1",
        choices: &["0", "1", "2"],
        about: "stops opening other users' FIFOs in world-writable sticky folders",
        values: "0 off, 1 sticky world-writable folders, 2 group-writable ones too",
        doc: FS,
    },
    Knob {
        category: "Security",
        name: "Protected regular files",
        source: Source::Sysctl("fs.protected_regular"),
        default: "0",
        systemd: "1",
        choices: &["0", "1", "2"],
        about: "stops opening other users' files with O_CREAT in world-writable sticky folders",
        values: "0 off, 1 sticky world-writable folders, 2 group-writable ones too",
        doc: FS,
    },
    Knob {
        category: "Security",
        name: "Core dumps of setuid programs",
        source: Source::Sysctl("fs.suid_dumpable"),
        default: "0",
        systemd: "2",
        choices: &["0", "1", "2"],
        about: "whether programs that changed privileges may dump core",
        values: "0 no, 1 yes (debugging only: leaks secrets), 2 readable by root only",
        doc: FS,
    },
    Knob {
        category: "Security",
        name: "Address randomization",
        source: Source::Sysctl("kernel.randomize_va_space"),
        default: "2",
        systemd: "",
        choices: &["0", "1", "2"],
        about: "randomizes where stacks, libraries and the heap are placed (ASLR)",
        values: "0 off, 1 stack, libraries and vDSO, 2 also the heap",
        doc: KERNEL,
    },
    // ---- crashes
    Knob {
        category: "Crashes",
        name: "Reboot after panic (s)",
        source: Source::Sysctl("kernel.panic"),
        default: "0",
        systemd: "",
        choices: &[],
        about: "seconds to wait before rebooting after a kernel panic",
        values: "seconds; 0 stays halted (to read the screen), below 0 reboots at once",
        doc: KERNEL,
    },
    Knob {
        category: "Crashes",
        name: "Panic on oops",
        source: Source::Sysctl("kernel.panic_on_oops"),
        default: "0 (build option)",
        systemd: "",
        choices: &["0", "1"],
        about: "whether a kernel oops (a bug) becomes a full panic",
        values: "1 with Reboot after panic restarts a server rather than run on in a broken state",
        doc: KERNEL,
    },
    Knob {
        category: "Crashes",
        name: "Core dump pattern",
        source: Source::Sysctl("kernel.core_pattern"),
        default: "core",
        systemd: "|systemd-coredump",
        choices: &[],
        about: "where crashing programs' core dumps go",
        values: "a file name pattern, or |program (systemd-coredump, apport, abrt take them so)",
        doc: KERNEL,
    },
    // ---- power and CPU
    Knob {
        category: "CPU",
        name: "CPU governor",
        source: Source::Sysfs { id: "cpu_governor", path: "/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor", choices: Some("/sys/devices/system/cpu/cpu0/cpufreq/scaling_available_governors"), cpus: true },
        default: "kernel build",
        systemd: "",
        choices: &[],
        about: "how CPU speed follows load (set on every CPU)",
        values: "performance, powersave, schedutil, ondemand... (what the driver offers)",
        doc: CPUFREQ,
    },
    Knob {
        category: "CPU",
        name: "NMI watchdog",
        source: Source::Sysctl("kernel.nmi_watchdog"),
        default: "1 (build option)",
        systemd: "",
        choices: &["0", "1"],
        about: "detects CPUs stuck with interrupts off (hard lockups)",
        values: "0 saves a little power on laptops and frees a perf counter",
        doc: KERNEL,
    },
    Knob {
        category: "Memory",
        name: "Writeback interval (cs)",
        source: Source::Sysctl("vm.dirty_writeback_centisecs"),
        default: "500",
        systemd: "",
        choices: &[],
        about: "how often, in hundredths of a second, the flusher writes dirty data out",
        values: "1500 on laptops (TLP) saves power; 100 for databases (tuned mssql)",
        doc: VM,
    },
    Knob {
        category: "Memory",
        name: "Dirty data age (cs)",
        source: Source::Sysctl("vm.dirty_expire_centisecs"),
        default: "3000",
        systemd: "",
        choices: &[],
        about: "how old dirty data gets, in hundredths of a second, before it must be written",
        values: "lower writes sooner (500 in tuned mssql); higher batches more (1500 TLP on battery)",
        doc: VM,
    },
    Knob {
        category: "Memory",
        name: "Swap read-ahead",
        source: Source::Sysctl("vm.page-cluster"),
        default: "3",
        systemd: "",
        choices: &["0", "1", "2", "3"],
        about: "pages read from swap at once, as a power of two",
        values: "0 with zram or fast SSD swap (CachyOS), where read-ahead only wastes work",
        doc: VM,
    },
    Knob {
        category: "Memory",
        name: "Compaction",
        source: Source::Sysctl("vm.compaction_proactiveness"),
        default: "20",
        systemd: "",
        choices: &[],
        about: "how hard the kernel compacts memory in the background (0 to 100)",
        values: "0 stops background compaction (fewer latency spikes); higher keeps huge pages available",
        doc: VM,
    },
    Knob {
        category: "Memory",
        name: "Huge page defrag",
        source: Source::Sysfs { id: "thp_defrag", path: "/sys/kernel/mm/transparent_hugepage/defrag", choices: None, cpus: false },
        default: "madvise (build option)",
        systemd: "",
        choices: &[],
        about: "whether a fault waits to defragment memory for a huge page",
        values: "defer+madvise (CachyOS) avoids stalls; always stalls to get huge pages",
        doc: THP,
    },
    Knob {
        category: "Memory",
        name: "Userfaultfd for users",
        source: Source::Sysctl("vm.unprivileged_userfaultfd"),
        default: "0",
        systemd: "",
        choices: &["0", "1"],
        about: "whether ordinary users may use userfaultfd (abused in kernel exploits)",
        values: "0 keeps it to privileged processes (KSPP)",
        doc: VM,
    },
    Knob {
        category: "Network",
        name: "Receive backlog",
        source: Source::Sysctl("net.core.netdev_max_backlog"),
        default: "1000",
        systemd: "",
        choices: &[],
        about: "packets queued per CPU when they arrive faster than the kernel takes them",
        values: "4096 (CachyOS) or more on fast links",
        doc: NET,
    },
    Knob {
        category: "Network",
        name: "SYN backlog",
        source: Source::Sysctl("net.ipv4.tcp_max_syn_backlog"),
        default: "scales with memory",
        systemd: "",
        choices: &[],
        about: "half-open connections remembered while their handshake completes",
        values: "raise together with Connection backlog on busy servers",
        doc: IP,
    },
    Knob {
        category: "Network",
        name: "Slow start after idle",
        source: Source::Sysctl("net.ipv4.tcp_slow_start_after_idle"),
        default: "1",
        systemd: "",
        choices: &["0", "1"],
        about: "whether an idle connection restarts slowly",
        values: "0 keeps long-lived connections fast after a pause (tuned network-throughput)",
        doc: IP,
    },
    Knob {
        category: "Network",
        name: "Unsent data limit",
        source: Source::Sysctl("net.ipv4.tcp_notsent_lowat"),
        default: "4294967295",
        systemd: "",
        choices: &[],
        about: "bytes of not-yet-sent data a socket may queue",
        values: "131072 (tuned network-throughput) cuts buffering latency",
        doc: IP,
    },
    Knob {
        category: "Network",
        name: "Max receive buffer",
        source: Source::Sysctl("net.core.rmem_max"),
        default: "212992",
        systemd: "",
        choices: &[],
        about: "the largest receive buffer a program may ask for, bytes",
        values: "4194304 (tuned mssql) and up for fast long links",
        doc: NET,
    },
    Knob {
        category: "Network",
        name: "Max send buffer",
        source: Source::Sysctl("net.core.wmem_max"),
        default: "212992",
        systemd: "",
        choices: &[],
        about: "the largest send buffer a program may ask for, bytes",
        values: "1048576 (tuned mssql) and up for fast long links",
        doc: NET,
    },
    Knob {
        category: "Network",
        name: "TCP receive buffers",
        source: Source::Sysctl("net.ipv4.tcp_rmem"),
        default: "4096 131072 6291456",
        systemd: "",
        choices: &[],
        about: "TCP's receive buffer: least, default and most, bytes",
        values: "4096 131072 16777216 (tuned network-throughput) for 10 Gb and faster",
        doc: IP,
    },
    Knob {
        category: "Network",
        name: "TCP send buffers",
        source: Source::Sysctl("net.ipv4.tcp_wmem"),
        default: "4096 16384 4194304",
        systemd: "",
        choices: &[],
        about: "TCP's send buffer: least, default and most, bytes",
        values: "4096 16384 16777216 (tuned network-throughput)",
        doc: IP,
    },
    Knob {
        category: "Network",
        name: "Busy polling (µs)",
        source: Source::Sysctl("net.core.busy_poll"),
        default: "0",
        systemd: "",
        choices: &[],
        about: "microseconds a poll or select spins waiting for packets",
        values: "50 (tuned hpc and network-latency) cuts latency at the cost of CPU",
        doc: NET,
    },
    Knob {
        category: "Network",
        name: "Busy reading (µs)",
        source: Source::Sysctl("net.core.busy_read"),
        default: "0",
        systemd: "",
        choices: &[],
        about: "microseconds a socket read spins waiting for packets",
        values: "50 (tuned hpc and network-latency)",
        doc: NET,
    },
    Knob {
        category: "Security",
        name: "BPF JIT hardening",
        source: Source::Sysctl("net.core.bpf_jit_harden"),
        default: "0",
        systemd: "",
        choices: &["0", "1", "2"],
        about: "blinds constants in BPF's compiled code against JIT spraying",
        values: "0 off, 1 for unprivileged users, 2 for all (KSPP)",
        doc: NET,
    },
    Knob {
        category: "Security",
        name: "Line discipline autoload",
        source: Source::Sysctl("dev.tty.ldisc_autoload"),
        default: "1 (build option)",
        systemd: "",
        choices: &["0", "1"],
        about: "whether opening a TTY may load a line discipline module",
        values: "0 stops users loading rarely used (and often buggy) modules this way (KSPP)",
        doc: KERNEL,
    },
    Knob {
        category: "Security",
        name: "TIOCSTI injection",
        source: Source::Sysctl("dev.tty.legacy_tiocsti"),
        default: "1 (build option)",
        systemd: "",
        choices: &["0", "1"],
        about: "whether a program can push keystrokes into a terminal (TIOCSTI)",
        values: "0 blocks the injection trick (KSPP), but breaks screen readers",
        doc: KERNEL,
    },
    Knob {
        category: "Security",
        name: "User namespaces",
        source: Source::Sysctl("user.max_user_namespaces"),
        default: "scales with memory",
        systemd: "",
        choices: &[],
        about: "how many user namespaces each user may create",
        values: "0 shrinks the kernel's exposure (KSPP) but breaks containers and browser sandboxes",
        doc: USER,
    },
    Knob {
        category: "Limits",
        name: "Async I/O requests",
        source: Source::Sysctl("fs.aio-max-nr"),
        default: "65536",
        systemd: "",
        choices: &[],
        about: "the most asynchronous I/O requests system-wide",
        values: "1048576 for Oracle and other databases that use AIO",
        doc: FS,
    },
    Knob {
        category: "CPU",
        name: "Energy preference",
        source: Source::Sysfs { id: "energy_preference", path: "/sys/devices/system/cpu/cpu0/cpufreq/energy_performance_preference", choices: Some("/sys/devices/system/cpu/cpu0/cpufreq/energy_performance_available_preferences"), cpus: true },
        default: "firmware",
        systemd: "",
        choices: &[],
        about: "the CPU's hint between speed and power (EPP, set on every CPU)",
        values: "performance, balance_performance, balance_power, power (TLP and power-profiles-daemon switch these)",
        doc: CPUFREQ,
    },
    Knob {
        category: "CPU",
        name: "Platform profile",
        source: Source::Sysfs { id: "platform_profile", path: "/sys/firmware/acpi/platform_profile", choices: Some("/sys/firmware/acpi/platform_profile_choices"), cpus: false },
        default: "firmware",
        systemd: "",
        choices: &[],
        about: "the laptop's fan and power mode, as its firmware offers",
        values: "low-power, balanced, performance (power-profiles-daemon switches these)",
        doc: PLATFORM,
    },
    Knob {
        category: "CPU",
        name: "PCIe power saving",
        source: Source::Sysfs { id: "pcie_aspm", path: "/sys/module/pcie_aspm/parameters/policy", choices: None, cpus: false },
        default: "default",
        systemd: "",
        choices: &[],
        about: "how far PCIe links may sleep (ASPM)",
        values: "default (the firmware's), performance, powersave, powersupersave",
        doc: ASPM,
    },
    Knob {
        category: "CPU",
        name: "Task autogroups",
        source: Source::Sysctl("kernel.sched_autogroup_enabled"),
        default: "1 (build option)",
        systemd: "",
        choices: &["0", "1"],
        about: "groups a terminal session's tasks so a big build doesn't starve the desktop",
        values: "1 for desktops; 0 for databases (tuned postgresql)",
        doc: KERNEL,
    },
    Knob {
        category: "CPU",
        name: "NUMA balancing",
        source: Source::Sysctl("kernel.numa_balancing"),
        default: "1 on NUMA machines",
        systemd: "",
        choices: &["0", "1"],
        about: "moves memory to the NUMA node of the CPU using it",
        values: "0 when the application places its own memory (tuned hpc, mssql)",
        doc: KERNEL,
    },
    Knob {
        category: "CPU",
        name: "Split lock penalty",
        source: Source::Sysctl("kernel.split_lock_mitigate"),
        default: "1",
        systemd: "",
        choices: &["0", "1"],
        about: "slows programs that do split-lock memory accesses (x86)",
        values: "0 can restore some games' speed, but lets one program stall the others",
        doc: KERNEL,
    },
    Knob {
        category: "Network",
        name: "Path MTU probing",
        source: Source::Sysctl("net.ipv4.tcp_mtu_probing"),
        default: "0",
        systemd: "",
        choices: &["0", "1", "2"],
        about: "TCP finds a working packet size itself when ICMP \"fragmentation needed\" messages are blocked",
        values: "0 off; 1 when a black hole is detected (ESnet recommends it for fast paths and jumbo frames); 2 always",
        doc: IP,
    },
    Knob {
        category: "Disks",
        name: "I/O scheduler",
        source: Source::Block { id: "io_scheduler", file: "queue/scheduler" },
        default: "kernel's choice",
        systemd: "",
        choices: &[],
        about: "how the disk's request queue orders reads and writes (one row per disk)",
        values: "none for NVMe and fast SSDs; mq-deadline for most SATA SSDs and hard disks; bfq for desktops on slow disks; kept at boot by a udev rule",
        doc: QUEUE,
    },
    Knob {
        category: "Disks",
        name: "Read-ahead (KiB)",
        source: Source::Block { id: "read_ahead_kb", file: "queue/read_ahead_kb" },
        default: "128",
        systemd: "",
        choices: &[],
        about: "how much the kernel reads ahead of a sequential reader (one row per disk)",
        values: "larger for streaming and backups on hard disks; databases with random reads often want less (MongoDB suggests 8 to 32)",
        doc: QUEUE,
    },
    Knob {
        category: "Network",
        name: "Connection tracking table",
        source: Source::Sysctl("net.netfilter.nf_conntrack_max"),
        default: "buckets",
        systemd: "",
        choices: &[],
        about: "how many connections the firewall can track; a full table drops new connections",
        values: "raise on busy NAT gateways, load balancers and Kubernetes nodes (kernel log: \"nf_conntrack: table full\"); kept in sysctl.d, which applies once nf_conntrack is loaded",
        doc: CONNTRACK,
    },
    Knob {
        category: "Network",
        name: "Connection tracking buckets",
        source: Source::Sysctl("net.netfilter.nf_conntrack_buckets"),
        default: "RAM/16384, 1024 to 262144",
        systemd: "",
        choices: &[],
        about: "size of the connection tracking hash table",
        values: "raise with the table size so lookups stay short (the kernel's own default makes them equal)",
        doc: CONNTRACK,
    },
    Knob {
        category: "Network",
        name: "Tracked idle TCP lifetime",
        source: Source::Sysctl("net.netfilter.nf_conntrack_tcp_timeout_established"),
        default: "432000",
        systemd: "",
        choices: &[],
        about: "seconds an idle established TCP connection stays in the tracking table (5 days)",
        values: "lower (3600 to 86400) on gateways whose table fills with abandoned connections",
        doc: CONNTRACK,
    },
    Knob {
        category: "Network",
        name: "TCP keepalive time",
        source: Source::Sysctl("net.ipv4.tcp_keepalive_time"),
        default: "7200",
        systemd: "",
        choices: &[],
        about: "seconds of silence before TCP sends the first keepalive probe on sockets that ask for them",
        values: "120 for MongoDB and clients behind cloud load balancers that drop idle connections",
        doc: IP,
    },
    Knob {
        category: "Network",
        name: "TCP retries before giving up",
        source: Source::Sysctl("net.ipv4.tcp_retries2"),
        default: "15",
        systemd: "",
        choices: &[],
        about: "retransmissions before an established connection is dropped (15 is about 15 minutes)",
        values: "5 (about 6 seconds) for clustered services that must notice a dead node fast (Elasticsearch)",
        doc: IP,
    },
    Knob {
        category: "Memory",
        name: "Zone reclaim",
        source: Source::Sysctl("vm.zone_reclaim_mode"),
        default: "0",
        systemd: "",
        choices: &[],
        about: "on NUMA machines, reclaim memory on the local node before using another node's (bitmask 1, 2, 4)",
        values: "0 for file servers and databases (MongoDB requires it); non-zero only for workloads partitioned per node",
        doc: VM,
    },
    Knob {
        category: "Memory",
        name: "Reserved huge pages",
        source: Source::Sysctl("vm.nr_hugepages"),
        default: "0",
        systemd: "",
        choices: &[],
        about: "huge pages set aside for programs that ask for them (PostgreSQL huge_pages, Oracle, DPDK)",
        values: "PostgreSQL prints the count it needs: postgres -D DATADIR -C shared_memory_size_in_huge_pages",
        doc: HUGETLB,
    },
    Knob {
        category: "Memory",
        name: "zswap",
        source: Source::Sysfs { id: "zswap", path: "/sys/module/zswap/parameters/enabled", choices: None, cpus: false },
        default: "build option",
        systemd: "",
        choices: &["Y", "N"],
        about: "a compressed cache in RAM in front of the swap device",
        values: "Y on machines with a swap disk; N when swap is on zram (compressing twice wastes CPU); zswap.enabled= at boot",
        doc: ZSWAP,
    },
    Knob {
        category: "Memory",
        name: "zswap pool limit (%)",
        source: Source::Sysfs { id: "zswap_max_pool_percent", path: "/sys/module/zswap/parameters/max_pool_percent", choices: None, cpus: false },
        default: "20",
        systemd: "",
        choices: &[],
        about: "the most RAM zswap's compressed pool may use, in percent",
        values: "raise for more swap held compressed in RAM, lower to keep RAM for programs",
        doc: ZSWAP,
    },
    Knob {
        category: "Security",
        name: "Lowest mappable address",
        source: Source::Sysctl("vm.mmap_min_addr"),
        default: "65536 (build option)",
        systemd: "",
        choices: &[],
        about: "memory below this can't be mapped, so kernel NULL-pointer bugs crash instead of being exploited",
        values: "65536 (ANSSI); only old 16-bit emulators need less",
        doc: VM,
    },
    Knob {
        category: "Security",
        name: "Oops limit",
        source: Source::Sysctl("kernel.oops_limit"),
        default: "10000",
        systemd: "",
        choices: &[],
        about: "after this many kernel oopses the kernel panics, ending repeated exploit attempts (6.2+)",
        values: "1 with kernel.panic set to reboot is the strict KSPP choice; it reboots on any oops",
        doc: KERNEL,
    },
    Knob {
        category: "Security",
        name: "Warning limit",
        source: Source::Sysctl("kernel.warn_limit"),
        default: "0",
        systemd: "",
        choices: &[],
        about: "after this many kernel warnings the kernel panics; 0 never (6.2+)",
        values: "1 is KSPP's strict choice for machines where a reboot is better than a damaged kernel",
        doc: KERNEL,
    },
    Knob {
        category: "Security",
        name: "io_uring",
        source: Source::Sysctl("kernel.io_uring_disabled"),
        default: "0",
        systemd: "",
        choices: &["0", "1", "2"],
        about: "who may create io_uring instances, a frequent source of kernel bugs (6.6+)",
        values: "0 everyone; 1 only root and the io_uring_group; 2 nobody (Google turns it off on ChromeOS and production servers)",
        doc: KERNEL,
    },
];

impl Knob {
    /// The name a profile uses for it: the sysctl key, or the /sys setting's id.
    pub fn id(&self) -> &'static str {
        match self.source {
            Source::Sysctl(k) => k,
            Source::Sysfs { id, .. } | Source::Block { id, .. } => id,
        }
    }

    /// Where it lives, for the table: the sysctl key or the /sys path.
    pub fn place(&self) -> String {
        match self.source {
            Source::Sysctl(k) => k.to_string(),
            Source::Sysfs { path, cpus, .. } => if cpus { path.replace("/cpu0/", "/cpu*/") } else { path.to_string() },
            Source::Block { file, .. } => format!("/sys/block/*/{file}"),
        }
    }
}

/// The setting a profile line names (by sysctl key or /sys id; `-` and `_` and `/` and `.` in a
/// sysctl key are the same thing).
pub fn knob_by_id(id: &str) -> Option<usize> {
    let n = |s: &str| s.trim().replace('/', ".").replace('-', "_").to_ascii_lowercase();
    KNOBS.iter().position(|k| n(k.id()) == n(id))
}

/// Settings (by sysctl key or /sys id) and the values to give them.
pub type Changes = Vec<(&'static str, String)>;

/// ESnet's Linux host tuning page, where the TCP buffer cases come from.
pub const ESNET: &str = "https://fasterdata.es.net/host-tuning/linux/";

/// TCP buffer settings for a link: the bandwidth-delay product of `mbit` megabits per second
/// over `rtt_ms` milliseconds, and the changes that let one connection fill it. The values are
/// ESnet's three published cases (up to 64 MB for 10 Gbit/s at 100 ms, 128 MB for 10 Gbit/s at
/// 200 ms or 40 Gbit/s at 50 ms, 2 GB for 100 Gbit/s), chosen by the product; below 4 MB the
/// kernel's defaults already suffice. Limits are raised, never lowered (">N").
pub fn bdp_changes(mbit: u64, rtt_ms: u64) -> Result<(u64, Changes), String> {
    if mbit == 0 || rtt_ms == 0 || mbit > 1_000_000 || rtt_ms > 2_000 {
        return Err("give the link speed in Mbit/s (1 to 1000000) and the round-trip time in ms (1 to 2000)".into());
    }
    // bits per second times seconds, in bytes
    let bdp = mbit * 1_000_000 / 8 * rtt_ms / 1000;
    let (core, rmem, wmem) = if bdp <= 4 << 20 {
        return Ok((bdp, Vec::new()));
    } else if bdp <= 125_000_000 {
        ("67108864", "4096 87380 33554432", "4096 65536 33554432")
    } else if bdp <= 250_000_000 {
        ("134217728", "4096 87380 67108864", "4096 65536 67108864")
    } else {
        ("2147483647", "4096 131072 1073741824", "4096 16384 1073741824")
    };
    Ok((
        bdp,
        vec![
            ("net.core.rmem_max", format!(">{core}")),
            ("net.core.wmem_max", format!(">{core}")),
            ("net.ipv4.tcp_rmem", format!(">{rmem}")),
            ("net.ipv4.tcp_wmem", format!(">{wmem}")),
            ("net.ipv4.tcp_mtu_probing", "1".to_string()),
            ("net.core.default_qdisc", "fq".to_string()),
        ],
    ))
}

/// A built-in profile: name, what it is for, where the values come from, and (setting, value)
/// pairs.
pub type Builtin = (&'static str, &'static str, &'static str, &'static [(&'static str, &'static str)]);

/// The built-in profiles: name, what it is for, where the values come from, and the values.
/// The tuned ones carry tuned's own values (profiles/NAME/tuned.conf at
/// github.com/redhat-performance/tuned, master 7e72aef), for the settings this list has;
/// "a|b|c" is tuned's "the first one this system offers". tuned's dirty_bytes=40% is the
/// dirty ratio 40 (its vm plugin writes a percentage to dirty_ratio).
pub const BUILTIN: &[Builtin] = &[
    (
        "throughput-performance",
        "servers: throughput over power saving (tuned)",
        "https://github.com/redhat-performance/tuned/blob/master/profiles/throughput-performance/tuned.conf",
        // ">2048" is tuned's "at least 2048": a higher value is left alone
        &[
            ("cpu_governor", "performance"),
            ("energy_preference", "performance"),
            ("platform_profile", "performance"),
            ("vm.swappiness", "10"),
            ("vm.dirty_ratio", "40"),
            ("vm.dirty_background_ratio", "10"),
            ("net.core.somaxconn", ">2048"),
        ],
    ),
    (
        "latency-performance",
        "low latency over power saving (tuned)",
        "https://github.com/redhat-performance/tuned/blob/master/profiles/latency-performance/tuned.conf",
        &[("cpu_governor", "performance"), ("platform_profile", "performance"), ("vm.swappiness", "10"), ("vm.dirty_ratio", "10"), ("vm.dirty_background_ratio", "3")],
    ),
    (
        "network-latency",
        "low network latency: latency-performance plus no huge pages (tuned)",
        "https://github.com/redhat-performance/tuned/blob/master/profiles/network-latency/tuned.conf",
        &[
            ("cpu_governor", "performance"),
            ("platform_profile", "performance"),
            ("vm.swappiness", "10"),
            ("vm.dirty_ratio", "10"),
            ("vm.dirty_background_ratio", "3"),
            ("transparent_hugepage", "never"),
            ("net.ipv4.tcp_fastopen", "3"),
            ("kernel.nmi_watchdog", "0"),
            ("net.core.busy_read", "50"),
            ("net.core.busy_poll", "50"),
            ("kernel.numa_balancing", "0"),
        ],
    ),
    (
        "virtual-guest",
        "virtual machines: throughput-performance with more swapping allowed and a lower dirty limit (tuned)",
        "https://github.com/redhat-performance/tuned/blob/master/profiles/virtual-guest/tuned.conf",
        &[
            ("cpu_governor", "performance"),
            ("energy_preference", "performance"),
            ("platform_profile", "performance"),
            ("vm.swappiness", "30"),
            ("vm.dirty_ratio", "30"),
            ("vm.dirty_background_ratio", "10"),
            ("net.core.somaxconn", ">2048"),
        ],
    ),
    (
        "balanced",
        "desktops and general use: performance and power balanced (tuned)",
        "https://github.com/redhat-performance/tuned/blob/master/profiles/balanced/tuned.conf",
        &[("cpu_governor", "schedutil|ondemand|powersave"), ("energy_preference", "balance_performance"), ("platform_profile", "balanced")],
    ),
    (
        "powersave",
        "laptops on battery: saves power over speed (tuned)",
        "https://github.com/redhat-performance/tuned/blob/master/profiles/powersave/tuned.conf",
        &[
            ("cpu_governor", "schedutil|conservative|powersave"),
            ("energy_preference", "power"),
            ("platform_profile", "low-power|quiet"),
            ("vm.dirty_writeback_centisecs", "1500"),
            ("kernel.nmi_watchdog", "0"),
        ],
    ),
    (
        "hardened-kspp",
        "kernel hardening from the Kernel Self Protection Project, reversible values only (namespaces and TIOCSTI left alone: they break containers and screen readers)",
        "https://kspp.github.io/Recommended_Settings",
        &[
            ("kernel.kptr_restrict", "2"),
            ("kernel.dmesg_restrict", "1"),
            // at least 2: Debian and Ubuntu ship 3 and 4, which is stricter
            ("kernel.perf_event_paranoid", ">2"),
            ("kernel.yama.ptrace_scope", "2"),
            ("kernel.randomize_va_space", "2"),
            ("fs.suid_dumpable", "0"),
            ("fs.protected_symlinks", "1"),
            ("fs.protected_hardlinks", "1"),
            ("fs.protected_fifos", "2"),
            ("fs.protected_regular", "2"),
            ("dev.tty.ldisc_autoload", "0"),
            ("kernel.unprivileged_bpf_disabled", "2"),
            ("net.core.bpf_jit_harden", "2"),
            ("vm.unprivileged_userfaultfd", "0"),
        ],
    ),
    (
        "desktop-responsive",
        "a desktop that stays responsive under load (CachyOS's settings; swappiness 100 assumes zram)",
        "https://github.com/CachyOS/CachyOS-Settings/tree/master/usr/lib",
        &[
            ("vm.swappiness", "100"),
            ("vm.vfs_cache_pressure", "50"),
            ("vm.dirty_ratio", "10"),
            ("vm.dirty_background_ratio", "3"),
            ("vm.page-cluster", "0"),
            ("kernel.nmi_watchdog", "0"),
            ("net.core.netdev_max_backlog", "4096"),
            ("thp_defrag", "defer+madvise"),
            ("kernel.sched_autogroup_enabled", "1"),
        ],
    ),
    (
        "gaming",
        "desktop-responsive, plus the memory maps Proton games need (Fedora's 1048576) and no split-lock penalty",
        "https://fedoraproject.org/wiki/Changes/IncreaseVmMaxMapCount",
        &[
            ("vm.swappiness", "100"),
            ("vm.vfs_cache_pressure", "50"),
            ("vm.dirty_ratio", "10"),
            ("vm.dirty_background_ratio", "3"),
            ("vm.page-cluster", "0"),
            ("kernel.nmi_watchdog", "0"),
            ("thp_defrag", "defer+madvise"),
            ("kernel.sched_autogroup_enabled", "1"),
            ("vm.max_map_count", "1048576"),
            ("kernel.split_lock_mitigate", "0"),
        ],
    ),
    (
        "laptop-battery",
        "longer battery life: what TLP and power-profiles-daemon set on battery",
        "https://github.com/linrunner/TLP/blob/main/defaults.conf",
        &[
            ("energy_preference", "balance_power|power"),
            ("platform_profile", "low-power|cool|quiet"),
            ("cpu_governor", "schedutil|powersave"),
            ("vm.dirty_writeback_centisecs", "1500"),
            ("vm.dirty_expire_centisecs", "1500"),
            ("kernel.nmi_watchdog", "0"),
        ],
    ),
    (
        "hpc-compute",
        "compute clusters: huge pages, no NUMA balancing, busy polling (tuned)",
        "https://github.com/redhat-performance/tuned/blob/master/profiles/hpc-compute/tuned.conf",
        &[
            ("cpu_governor", "performance"),
            ("platform_profile", "performance"),
            ("vm.swappiness", "10"),
            ("vm.dirty_ratio", "10"),
            ("vm.dirty_background_ratio", "3"),
            ("transparent_hugepage", "always"),
            ("vm.zone_reclaim_mode", "1"),
            ("kernel.numa_balancing", "0"),
            ("net.core.busy_read", "50"),
            ("net.core.busy_poll", "50"),
            ("net.ipv4.tcp_fastopen", "3"),
        ],
    ),
    (
        "network-throughput",
        "fast networks: throughput-performance plus larger TCP buffers (tuned)",
        "https://github.com/redhat-performance/tuned/blob/master/profiles/network-throughput/tuned.conf",
        &[
            ("cpu_governor", "performance"),
            ("energy_preference", "performance"),
            ("platform_profile", "performance"),
            ("vm.swappiness", "10"),
            ("vm.dirty_ratio", "40"),
            ("vm.dirty_background_ratio", "10"),
            ("net.core.somaxconn", ">2048"),
            ("net.ipv4.tcp_notsent_lowat", "131072"),
            ("net.ipv4.tcp_slow_start_after_idle", "0"),
            ("net.ipv4.tcp_rmem", "4096 131072 16777216"),
            ("net.ipv4.tcp_wmem", "4096 16384 16777216"),
        ],
    ),
    (
        "postgresql",
        "PostgreSQL servers: little swapping, no task autogroups, no transparent huge pages (tuned's postgresql profile)",
        "https://github.com/redhat-performance/tuned/blob/master/profiles/postgresql/tuned.conf",
        // tuned's absolute dirty_bytes (512 MiB, background 64 MiB) have no setting here
        &[
            ("cpu_governor", "performance"),
            ("energy_preference", "performance"),
            ("platform_profile", "performance"),
            ("vm.swappiness", "3"),
            ("kernel.sched_autogroup_enabled", "0"),
            ("transparent_hugepage", "never"),
            ("net.core.somaxconn", ">2048"),
        ],
    ),
    (
        "mssql",
        "Microsoft SQL Server on Linux (tuned's mssql profile, matching Microsoft's guidance)",
        "https://learn.microsoft.com/en-us/sql/linux/sql-server-linux-performance-best-practices",
        &[
            ("cpu_governor", "performance"),
            ("energy_preference", "performance"),
            ("platform_profile", "performance"),
            ("net.core.somaxconn", ">2048"),
            ("vm.swappiness", "1"),
            ("vm.dirty_ratio", "80"),
            ("vm.dirty_background_ratio", "3"),
            ("vm.dirty_expire_centisecs", "500"),
            ("vm.dirty_writeback_centisecs", "100"),
            ("vm.max_map_count", "1600000"),
            ("net.core.rmem_max", "4194304"),
            ("net.core.wmem_max", "1048576"),
            ("kernel.numa_balancing", "0"),
            ("transparent_hugepage", "always"),
        ],
    ),
    (
        "kernel-defaults",
        "back to the kernel's documented defaults for memory and crash settings",
        "https://docs.kernel.org/admin-guide/sysctl/vm.html",
        &[
            ("vm.swappiness", "60"),
            ("vm.vfs_cache_pressure", "100"),
            ("vm.dirty_ratio", "20"),
            ("vm.dirty_background_ratio", "10"),
            ("vm.overcommit_memory", "0"),
            ("vm.panic_on_oom", "0"),
            ("net.ipv4.tcp_fastopen", "1"),
            ("kernel.panic", "0"),
        ],
    ),
];

/// The built-in profile suggested for this machine, as tuned-adm recommend picks (its
/// recommend.conf: a VM gets virtual-guest, a server throughput-performance, anything else
/// balanced). tuned tells a server by /etc/system-release-cpe; here a machine that doesn't boot
/// to a desktop counts as one.
pub fn recommended(f: &Facts) -> &'static str {
    if f.virt.as_deref().is_some_and(|v| !matches!(v, "docker" | "podman" | "lxc" | "lxc-libvirt" | "systemd-nspawn" | "openvz" | "wsl" | "container-other")) {
        "virtual-guest"
    } else if !f.graphical && !f.battery {
        "throughput-performance"
    } else {
        "balanced"
    }
}

/// A profile value "a|b|c" (tuned's syntax): the first that this setting takes here, else the
/// first.
fn first_available(value: &str, choices: &[String]) -> String {
    if !value.contains('|') {
        return value.to_string();
    }
    let alts: Vec<&str> = value.split('|').map(str::trim).collect();
    alts.iter().find(|a| choices.iter().any(|c| c == *a)).or(alts.first()).map(|s| s.to_string()).unwrap_or_default()
}

/// A setting as it is now.
#[derive(Clone, Debug)]
pub struct Row {
    /// Its place in KNOBS.
    pub knob: usize,
    /// The value now; None when this system doesn't have it.
    pub value: Option<String>,
    /// The values it takes here (from the kernel's own list where there is one).
    pub choices: Vec<String>,
    /// The value set at boot and the file that sets it, when one does.
    pub boot: Option<(String, String)>,
    /// The disk, for a setting kept per disk (Source::Block).
    pub dev: Option<String>,
    /// The default worked out on this machine where the knob's default names another setting
    /// (nf_conntrack_max defaults to nf_conntrack_buckets); None: the knob's own default.
    pub default: Option<String>,
}

impl Row {
    /// The setting this row is about.
    pub fn knob(&self) -> &'static Knob {
        &KNOBS[self.knob]
    }

    /// Its name for the table: the setting's, with the disk for a per-disk one.
    pub fn label(&self) -> String {
        match &self.dev {
            Some(d) => format!("{} ({d})", self.knob().name),
            None => self.knob().name.to_string(),
        }
    }

    /// Whether the value now differs from both the kernel's documented default and what
    /// upstream systemd sets (false when the default depends on the build or the hardware).
    pub fn changed(&self) -> bool {
        let Some(v) = &self.value else { return false };
        let k = self.knob();
        // a default the kernel's build picks can't be told apart from a choice
        if k.default.contains("build option") {
            return false;
        }
        let d = self.default.clone().unwrap_or_else(|| k.default.trim().to_string());
        let plain = |d: &str| !d.is_empty() && (d.split_whitespace().all(|w| w.parse::<i64>().is_ok()) || !d.contains(' '));
        if !plain(&d) {
            return false;
        }
        let sd = k.systemd;
        let matches_systemd = !sd.is_empty() && (norm(v) == norm(sd) || (sd.starts_with('|') && v.starts_with('|') && v.contains(sd.trim_start_matches('|'))));
        norm(v) != norm(&d) && !matches_systemd
    }
}

/// `s` with each run of whitespace made one space, so values compare as words
/// ("32768\t60999" is "32768 60999").
fn norm(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// A /sys file's value and choices: "always [madvise] never" is madvise of three; a plain value
/// has no choices of its own.
pub fn parse_bracketed(s: &str) -> (String, Vec<String>) {
    let words: Vec<&str> = s.split_whitespace().collect();
    match words.iter().find(|w| w.starts_with('[') && w.ends_with(']')) {
        Some(w) => (w.trim_matches(|c| c == '[' || c == ']').to_string(), words.iter().map(|w| w.trim_matches(|c| c == '[' || c == ']').to_string()).collect()),
        None => (norm(s), Vec::new()),
    }
}

/// /etc/tmpfiles.d file that writes the /sys settings kept after reboot.
pub const TMPFILES: &str = "/etc/tmpfiles.d/ctrlpanel-tuning.conf";

/// The `w` lines of ctrlpanel's tmpfiles.d file: path to value.
fn tmpfiles_lines(text: &str) -> std::collections::BTreeMap<String, String> {
    text.lines()
        .filter_map(|l| {
            // tmpfiles.d(5): TYPE PATH MODE USER GROUP AGE ARGUMENT, the value being the argument
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() >= 7 && (f[0] == "w" || f[0] == "w+")).then(|| (f[1].to_string(), f[6..].join(" ")))
        })
        .collect()
}

/// ctrlpanel's udev rules for the per-disk settings: applied whenever a disk appears, so they
/// hold after a reboot and for disks plugged in later.
pub const UDEV_RULES: &str = "/etc/udev/rules.d/60-ctrlpanel-block.rules";

/// The (disk, file) to value pairs of ctrlpanel's udev rules file. A line looks like
/// `ACTION=="add|change", KERNEL=="sda", ATTR{queue/scheduler}="mq-deadline"`.
pub fn udev_lines(text: &str) -> std::collections::BTreeMap<(String, String), String> {
    let mut m = std::collections::BTreeMap::new();
    for l in text.lines().map(str::trim).filter(|l| !l.starts_with('#')) {
        let dev = l.split("KERNEL==\"").nth(1).and_then(|r| r.split('"').next());
        let attr = l.split("ATTR{").nth(1).and_then(|r| r.split_once("}=\"")).and_then(|(f, r)| Some((f, r.split('"').next()?)));
        if let (Some(d), Some((f, v))) = (dev, attr) {
            m.insert((d.to_string(), f.to_string()), v.to_string());
        }
    }
    m
}

/// The whole disks whose queue settings can be changed: /sys/block entries other than loop,
/// RAM, zram, device-mapper and md devices (which pass requests to the disks under them),
/// network block devices, optical and floppy drives.
pub fn block_devices(root: &Root) -> Vec<String> {
    const SKIP: [&str; 8] = ["loop", "ram", "zram", "dm-", "md", "nbd", "sr", "fd"];
    let mut v: Vec<String> = root.list("/sys/block").into_iter().filter(|d| !SKIP.iter().any(|p| d.starts_with(p))).filter(|d| root.read_string(&format!("/sys/block/{d}/queue/scheduler")).is_some()).collect();
    v.sort();
    v
}

/// Every setting with its value now (in KNOBS order; a per-disk setting has one row per disk).
pub fn read(ctx: &Ctx) -> Vec<Row> {
    let root: &Root = &ctx.root;
    let kept = tmpfiles_lines(&ctx.file(TMPFILES).unwrap_or_default());
    let udev = udev_lines(&ctx.file(UDEV_RULES).unwrap_or_default());
    let disks = block_devices(root);
    let mut rows: Vec<Row> = KNOBS
        .iter()
        .enumerate()
        .flat_map(|(i, k)| match k.source {
            Source::Sysctl(key) => {
                let value = security::sysctl_runtime(ctx, key);
                let mut choices: Vec<String> = k.choices.iter().map(|c| c.to_string()).collect();
                if key == "net.ipv4.tcp_congestion_control" {
                    choices = security::sysctl_runtime(ctx, "net.ipv4.tcp_available_congestion_control").map(|v| v.split_whitespace().map(str::to_string).collect()).unwrap_or_default();
                }
                vec![Row { knob: i, value, choices, boot: security::sysctl_persisted(ctx, key), dev: None, default: None }]
            }
            Source::Sysfs { path, choices, .. } => {
                let raw = root.read_string(path);
                let (value, mut ch) = raw.as_deref().map(parse_bracketed).map_or((None, Vec::new()), |(v, c)| (Some(v), c));
                if let Some(cp) = choices {
                    ch = root.read_string(cp).map(|s| s.split_whitespace().map(str::to_string).collect()).unwrap_or_default();
                }
                // a plain value (zswap's Y or N) takes the choices the list gives
                if ch.is_empty() {
                    ch = k.choices.iter().map(|c| c.to_string()).collect();
                }
                let boot = kept.iter().find(|(p, _)| p.as_str() == path || (path.contains("/cpu0/") && p.as_str() == path.replace("/cpu0/", "/cpu*/"))).map(|(_, v)| (v.clone(), TMPFILES.to_string()));
                vec![Row { knob: i, value, choices: ch, boot, dev: None, default: None }]
            }
            Source::Block { file, .. } => {
                if disks.is_empty() {
                    return vec![Row { knob: i, value: None, choices: Vec::new(), boot: None, dev: None, default: None }];
                }
                disks
                    .iter()
                    .map(|d| {
                        let (value, choices) = root.read_string(&format!("/sys/block/{d}/{file}")).as_deref().map(parse_bracketed).map_or((None, Vec::new()), |(v, c)| (Some(v), c));
                        let boot = udev.get(&(d.clone(), file.to_string())).map(|v| (v.clone(), UDEV_RULES.to_string()));
                        Row { knob: i, value, choices, boot, dev: Some(d.clone()), default: None }
                    })
                    .collect()
            }
        })
        .collect();
    resolve_defaults(&mut rows);
    rows
}

/// Work out the defaults that name another setting: nf_conntrack_max is as large as
/// nf_conntrack_buckets unless it was set (Documentation/networking/nf_conntrack-sysctl.rst).
pub fn resolve_defaults(rows: &mut [Row]) {
    let buckets = rows.iter().find(|r| r.knob().id() == "net.netfilter.nf_conntrack_buckets").and_then(|r| r.value.clone());
    for r in rows.iter_mut().filter(|r| r.knob().default == "buckets") {
        r.default = buckets.clone();
    }
}

/// The plan that sets a per-disk setting: the /sys file now, and (kept) a udev rule.
fn set_block_plan(ctx: &Ctx, row: &Row, file: &str, value: &str, keep: bool) -> Result<Plan, String> {
    let k = row.knob();
    let dev = row.dev.clone().ok_or_else(|| format!("{}: no disk here", k.name))?;
    // the disk's name and the value go into a udev rule: plain names and words only
    if dev.is_empty() || !dev.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(format!("unexpected disk name {dev}"));
    }
    if row.choices.is_empty() && !value.chars().all(|c| c.is_ascii_digit()) {
        return Err(format!("{} takes a number", k.name));
    }
    if value.is_empty() || !value.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return Err(format!("{} takes a single word", k.name));
    }
    let path = format!("/sys/block/{dev}/{file}");
    let old = row.value.clone().unwrap_or_default();
    let mut plan = Plan::new(format!("Set {} = {value}{}", row.label(), if keep { " (now and at boot)" } else { " (until reboot)" }), "kernel");
    if old != value {
        let script = "printf '%s\\n' \"$1\" > \"$2\"";
        let argv = |v: &str| vec!["sh".to_string(), "-c".into(), script.into(), "sh".into(), v.to_string(), path.clone()];
        plan.steps.push(Step::Run { argv: argv(value), undo: (!old.is_empty()).then(|| argv(&old)) });
    }
    let mut rules = udev_lines(&ctx.file(UDEV_RULES).unwrap_or_default());
    let before = rules.clone();
    let key = (dev.clone(), file.to_string());
    if keep {
        rules.insert(key, value.to_string());
    } else {
        rules.remove(&key);
    }
    if rules != before {
        let mut content = String::from(
            "# Managed by ctrlpanel: per-disk settings from Kernel > Tuning, applied by udev whenever the\n\
             # disk appears (at boot and when plugged in). Disk names can change between boots.\n",
        );
        for ((d, f), v) in &rules {
            content.push_str(&format!("ACTION==\"add|change\", KERNEL==\"{d}\", ATTR{{{f}}}=\"{v}\"\n"));
        }
        plan.steps.insert(0, Step::Write { path: UDEV_RULES.into(), content, mode: 0o644 });
        plan.after.push(vec!["udevadm".into(), "control".into(), "--reload".into()]);
    }
    if plan.steps.is_empty() {
        return Err(format!("{} is {value} already", row.label()));
    }
    Ok(plan)
}

/// The plan that sets one setting: now, and at boot when `keep`.
/// What each value of a sysctl means, from the kernel's documentation, and values a
/// distribution's kernel adds (marked by whose): for the settings form and the details.
pub fn levels(key: &str) -> &'static [(&'static str, &'static str)] {
    LEVELS.iter().find(|(k, _)| *k == key).map_or(&[], |(_, v)| v)
}

/// The value meanings by sysctl (see [`levels`]). Sources: docs.kernel.org admin-guide/sysctl
/// (kernel, vm, fs, net), networking/ip-sysctl, admin-guide/LSM/Yama; distribution levels from
/// their kernel patches.
const LEVELS: &[(&str, &[(&str, &str)])] = &[
    // admin-guide/sysctl/vm
    ("vm.overcommit_memory", &[
        ("0", "heuristic: refuses obvious overcommits of RAM plus swap (the default)"),
        ("1", "always overcommit: allocations succeed until memory really runs out (Redis asks for it)"),
        ("2", "never overcommit: strict accounting against swap plus overcommit_ratio of RAM"),
    ]),
    ("vm.panic_on_oom", &[
        ("0", "the OOM killer ends a process and the system goes on (the default)"),
        ("1", "panic, unless the shortage is limited to a cgroup, cpuset or memory policy"),
        ("2", "always panic, even for a cgroup's or cpuset's shortage"),
    ]),
    ("vm.page-cluster", &[
        ("0", "one page per swap read: no read-ahead (zram, fast SSD swap)"),
        ("1", "two pages per swap read"),
        ("2", "four pages per swap read"),
        ("3", "eight pages per swap read (the default)"),
    ]),
    ("vm.unprivileged_userfaultfd", &[
        ("0", "users without CAP_SYS_PTRACE handle only user-mode faults (the default)"),
        ("1", "any user may use userfaultfd without limits"),
    ]),
    // networking/ip-sysctl and admin-guide/sysctl/net
    ("net.ipv4.ip_forward", &[
        ("0", "this host doesn't route IPv4 between interfaces (the default)"),
        ("1", "routes IPv4 between interfaces; writing it resets every interface's own settings to the defaults"),
    ]),
    ("net.ipv6.conf.all.forwarding", &[
        ("0", "this host doesn't route IPv6"),
        ("1", "routes IPv6 on every interface; router advertisements are then ignored unless accept_ra is 2"),
    ]),
    ("net.core.default_qdisc", &[
        ("pfifo_fast", "the kernel's built-in default: three priority bands, no queue management"),
        ("fq_codel", "fair queueing with CoDel: keeps latency low under load, needs no tuning"),
        ("fq", "fair queueing with pacing: the pair for the bbr congestion control"),
        ("cake", "fair queueing, shaping and NAT awareness in one (sch_cake module)"),
    ]),
    ("net.ipv4.icmp_echo_ignore_all", &[
        ("0", "answers ping (the default)"),
        ("1", "ignores every ping to this host: hides it, and breaks monitoring that pings"),
    ]),
    ("net.ipv6.conf.all.disable_ipv6", &[
        ("0", "IPv6 on (the default)"),
        ("1", "IPv6 off on every interface; writing all also sets default, for new interfaces"),
    ]),
    ("net.ipv4.tcp_syncookies", &[
        ("0", "no SYN cookies: a SYN flood fills the queue"),
        ("1", "SYN cookies when a listener's SYN queue overflows (the default)"),
        ("2", "SYN cookies always (for testing)"),
    ]),
    ("net.ipv4.tcp_fastopen", &[
        ("0", "TCP Fast Open off"),
        ("1", "as a client: data in the opening SYN (the default)"),
        ("2", "as a server: accept data in the SYN"),
        ("3", "both client and server"),
        // other bits combine with those: 0x4 client without a cookie, 0x200 server without
        // one, 0x400 every listener
    ]),
    ("net.ipv4.tcp_slow_start_after_idle", &[
        ("0", "a connection keeps its speed after a pause"),
        ("1", "a connection starts slow again after an idle period, RFC 2861 (the default)"),
    ]),
    ("net.ipv4.tcp_mtu_probing", &[
        ("0", "off: the path MTU comes only from ICMP (the default)"),
        ("1", "probing starts once an ICMP black hole is detected (ESnet recommends it for fast paths and jumbo frames)"),
        ("2", "always on, starting from tcp_base_mss"),
    ]),
    ("net.core.bpf_jit_harden", &[
        ("0", "BPF JIT hardening off (the default)"),
        ("1", "hardening for programs of unprivileged users"),
        ("2", "hardening for every program"),
    ]),
    // admin-guide/sysctl/kernel and admin-guide/LSM/Yama
    ("kernel.dmesg_restrict", &[
        ("0", "anyone may read the kernel log"),
        ("1", "reading the kernel log (dmesg) needs CAP_SYSLOG"),
    ]),
    ("kernel.kptr_restrict", &[
        ("0", "kernel addresses printed hashed"),
        ("1", "%pK addresses show as zeros unless the reader has CAP_SYSLOG"),
        ("2", "%pK addresses always show as zeros"),
    ]),
    ("kernel.yama.ptrace_scope", &[
        ("0", "classic: a process may attach to any of the same user's processes"),
        ("1", "restricted: only to its descendants, or one that allows it (PR_SET_PTRACER)"),
        ("2", "admin only: attaching needs CAP_SYS_PTRACE"),
        ("3", "no attaching at all; can't be changed again until reboot"),
    ]),
    ("kernel.unprivileged_bpf_disabled", &[
        ("0", "ordinary users may call bpf()"),
        ("1", "no bpf() for ordinary users, and it can't be turned back on until reboot"),
        ("2", "no bpf() for ordinary users; an admin may set 0 or 1 later"),
    ]),
    // upstream -1 to 2 (default 2); 3 is Debian's patch (2016, also Ubuntu since 16.10, LP
    // #1612790); 4 is Ubuntu's own (its capability check: Ubuntu kernel-team SRU for LP #2131046)
    ("kernel.perf_event_paranoid", &[
        ("-1", "every user may use (almost) every event, and the mlock limit is ignored"),
        ("0", "users without CAP_PERFMON: no ftrace function or raw tracepoints"),
        ("1", "as 0, and no CPU-wide events: users measure only their own programs"),
        ("2", "as 1, and no kernel profiling (the kernel's default)"),
        ("3", "Debian's and Ubuntu's kernels: no perf events at all without CAP_SYS_ADMIN"),
        ("4", "Ubuntu's kernels: no perf events at all without CAP_SYS_ADMIN (CAP_PERFMON too once Ubuntu's fix for LP #2131046 is in)"),
    ]),
    ("kernel.randomize_va_space", &[
        ("0", "no address randomization"),
        ("1", "stack, mmap base, libraries and vDSO randomized"),
        ("2", "as 1, and the heap too (the default without CONFIG_COMPAT_BRK)"),
    ]),
    ("kernel.panic_on_oops", &[
        ("0", "try to go on after an oops"),
        ("1", "panic at once (and reboot, when kernel.panic is set)"),
    ]),
    ("kernel.nmi_watchdog", &[
        ("0", "hard lockup detector off"),
        ("1", "hard lockup detector on (off by default in KVM guests)"),
    ]),
    ("kernel.numa_balancing", &[
        ("0", "off: memory stays on the node it was allocated on"),
        ("1", "moves pages next to the CPU using them, for less remote memory access"),
        ("2", "memory tiering: hot pages to fast memory"),
        ("3", "both"),
    ]),
    ("kernel.split_lock_mitigate", &[
        ("0", "only a warning in the kernel log when a program splits a lock"),
        ("1", "slows down a program that splits locks, so it can't stall the others (the default)"),
    ]),
    ("kernel.io_uring_disabled", &[
        ("0", "every process may create io_uring instances (the default)"),
        ("1", "only privileged processes and the io_uring_group may"),
        ("2", "no process may create one, those open keep working (Google does this on ChromeOS and its production servers)"),
    ]),
    // sched_autogroup_enabled: admin-guide/sysctl/kernel; dev.tty: Kconfig LDISC_AUTOLOAD,
    // LEGACY_TIOCSTI help
    ("kernel.sched_autogroup_enabled", &[
        ("0", "no autogroups: every task competes on its own"),
        ("1", "each session gets its own scheduler group, so a busy build doesn't slow the desktop"),
    ]),
    ("dev.tty.ldisc_autoload", &[
        ("0", "only CAP_SYS_MODULE processes may load a line discipline module by using it"),
        ("1", "any user may load one by opening a tty with it"),
    ]),
    ("dev.tty.legacy_tiocsti", &[
        ("0", "pushing characters into a terminal's input (TIOCSTI) needs CAP_SYS_ADMIN"),
        ("1", "any process may push characters into its terminal's input"),
    ]),
    // admin-guide/sysctl/fs
    ("fs.protected_symlinks", &[
        ("0", "symlinks followed anywhere"),
        ("1", "in sticky world-writable folders (/tmp), only the owner's or the folder owner's links are followed"),
    ]),
    ("fs.protected_hardlinks", &[
        ("0", "anyone may hard-link any file"),
        ("1", "a hard link needs ownership of the file, or read and write access to it"),
    ]),
    ("fs.protected_fifos", &[
        ("0", "no limits"),
        ("1", "in sticky world-writable folders, no O_CREAT open of someone else's FIFO"),
        ("2", "as 1, and in sticky group-writable folders"),
    ]),
    ("fs.protected_regular", &[
        ("0", "no limits"),
        ("1", "in sticky world-writable folders, no O_CREAT open of someone else's file"),
        ("2", "as 1, and in sticky group-writable folders"),
    ]),
    ("fs.suid_dumpable", &[
        ("0", "no core dumps of programs that changed privileges (the default)"),
        ("1", "debugging: every program dumps core, owned by the user (leaks secrets)"),
        ("2", "dumps only to a pipe handler or an absolute path in core_pattern, readable by root"),
    ]),
];

/// A setting whose value here isn't what the panel offers or describes: the setting's label,
/// its value, and what is off. For `ctrlpanel tune check`: a distribution's kernel can differ
/// from the kernel's documentation (Debian's and Ubuntu's perf_event_paranoid levels, say).
pub fn check(rows: &[Row]) -> Vec<(String, String, String)> {
    let mut v = Vec::new();
    for r in rows {
        let Some(now) = r.value.as_deref() else { continue };
        let k = r.knob();
        let described = match k.source {
            Source::Sysctl(key) => {
                let l = levels(key);
                l.is_empty() || l.iter().any(|(val, _)| *val == now)
            }
            _ => true,
        };
        let listed = r.choices.is_empty() || r.choices.iter().any(|c| c == now);
        match (listed, described) {
            (true, true) => {}
            (false, true) => v.push((r.label(), now.to_string(), format!("not among the choices ({}), but described: the form offers it as it is", r.choices.join(", ")))),
            (_, false) => v.push((r.label(), now.to_string(), format!("no description for this value (documented: {})", match k.source {
                Source::Sysctl(key) => levels(key).iter().map(|(val, _)| *val).collect::<Vec<_>>().join(", "),
                _ => String::new(),
            }))),
        }
    }
    v
}

/// The setting's own advice (`Knob::values`) where it says more than [`levels`] already does: a
/// text that only lists what two or more of the values mean is left out.
pub fn advice(k: &Knob) -> Option<&'static str> {
    let Source::Sysctl(key) = k.source else { return Some(k.values) };
    let l = levels(key);
    let listed = k.values.split([',', ';']).filter(|part| part.split_whitespace().next().is_some_and(|t| l.iter().any(|(v, _)| *v == t))).count();
    (listed < 2).then_some(k.values)
}

/// Set a setting to `value`: one of its choices, or for a sysctl any value its kernel takes (a
/// distribution's own level, a bitmask the list doesn't spell out), noted in the preview.
pub fn set_plan(ctx: &Ctx, row: &Row, value: &str, keep: bool) -> Result<Plan, String> {
    let k = row.knob();
    let value = norm(value);
    let commit = (k.id() == "vm.overcommit_memory" && value == "2").then(|| Commit::read(&ctx.root)).flatten();
    if let Some(e) = commit.and_then(Commit::refusal) {
        return Err(e);
    }
    let off_list = !row.choices.is_empty() && !row.choices.contains(&value);
    if off_list {
        let Source::Sysctl(key) = k.source else { return Err(format!("{} takes one of: {}", k.name, row.choices.join(", "))) };
        let numeric = row.choices.iter().all(|c| c.parse::<i64>().is_ok());
        let ok = if numeric { value.parse::<i64>().is_ok() } else { !value.is_empty() && value.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') };
        if !ok {
            return Err(format!("{} takes {}", k.name, if numeric { "a whole number" } else { "one word (letters, digits, _ and -)" }));
        }
        let mut p = set_plan_any(ctx, row, &value, keep)?;
        let known = levels(key).iter().find(|(v, _)| *v == value).map(|(_, m)| m.to_string());
        p.notes.insert(0, match known {
            Some(m) => format!("{value}: {m}"),
            None => format!("{value} isn't one of the values listed for {} ({}): the kernel decides, and if it refuses the value nothing is changed", k.name, row.choices.join(", ")),
        });
        return Ok(p);
    }
    let mut p = set_plan_any(ctx, row, &value, keep)?;
    if let Some(c) = commit {
        p.notes.push(format!("{}: past that, programs can't reserve memory or start", c.says()));
    }
    Ok(p)
}

/// [`set_plan`] once the value has been checked.
fn set_plan_any(ctx: &Ctx, row: &Row, value: &str, keep: bool) -> Result<Plan, String> {
    let k = row.knob();
    let value = value.to_string();
    match k.source {
        Source::Sysctl(key) => security::set_sysctl_plan(ctx, key, &value, keep),
        Source::Block { file, .. } => set_block_plan(ctx, row, file, &value, keep),
        Source::Sysfs { path, cpus, .. } => {
            // A /sys value is one word the kernel lists; anything else is refused before it
            // reaches a shell.
            // (letters, digits, _ - and +: defer+madvise is a huge-page defrag mode)
            if value.is_empty() || !value.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '+') {
                return Err(format!("{} takes a single word", k.name));
            }
            let files: Vec<String> = if cpus {
                let base = "/sys/devices/system/cpu";
                let mut v: Vec<String> = ctx
                    .root
                    .list(base)
                    .into_iter()
                    .filter(|n| n.strip_prefix("cpu").is_some_and(|r| !r.is_empty() && r.chars().all(|c| c.is_ascii_digit())))
                    .map(|n| path.replace("/cpu0/", &format!("/{n}/")))
                    .filter(|p| ctx.root.read_string(p).is_some())
                    .collect();
                v.sort();
                v
            } else {
                vec![path.to_string()]
            };
            let old = row.value.clone().unwrap_or_default();
            let mut plan = Plan::new(format!("Set {} = {value}{}", k.name, if keep { " (now and at boot)" } else { " (until reboot)" }), "kernel");
            if old != value {
                // the value and the files are the script's arguments ($1, then "$@"), never part of its
                // text, so nothing in them is read by the shell
                let script = "v=$1; shift; for f in \"$@\"; do printf '%s\\n' \"$v\" > \"$f\" || exit 1; done";
                let argv = |v: &str| [vec!["sh".to_string(), "-c".into(), script.into(), "sh".into(), v.to_string()], files.clone()].concat();
                plan.steps.push(Step::Run { argv: argv(&value), undo: (!old.is_empty()).then(|| argv(&old)) });
            }
            let mut kept = tmpfiles_lines(&ctx.file(TMPFILES).unwrap_or_default());
            let line_path = if cpus { path.replace("/cpu0/", "/cpu*/") } else { path.to_string() };
            let before = kept.clone();
            if keep {
                kept.insert(line_path, value.clone());
            } else {
                kept.remove(&line_path);
            }
            if kept != before {
                let mut content = String::from(
                    "# Managed by ctrlpanel: /sys settings from Kernel > Tuning, written at every boot by\n\
                     # systemd-tmpfiles (tmpfiles.d(5), type w). Delete a line to stop setting it.\n",
                );
                for (p, v) in &kept {
                    content.push_str(&format!("w {p} - - - - {v}\n"));
                }
                plan.steps.insert(0, Step::Write { path: TMPFILES.into(), content, mode: 0o644 });
            }
            if plan.steps.is_empty() {
                return Err(format!("{} is {value} already", k.name));
            }
            Ok(plan)
        }
    }
}

/// Whether a value meets a profile's: the same words, or for tuned's `>N` ("at least N") a
/// number of N or more.
pub fn meets(now: &str, want: &str) -> bool {
    match want.trim().strip_prefix('>') {
        Some(n) => raised(now, n).is_some_and(|r| norm(&r) == norm(now)),
        None => norm(now) == norm(want),
    }
}

/// `now` raised to at least `want`, number by number (for "min default max" triples such as
/// tcp_rmem, each part on its own); None when either isn't all numbers or their counts differ.
pub fn raised(now: &str, want: &str) -> Option<String> {
    let a: Vec<i64> = now.split_whitespace().map(|x| x.parse().ok()).collect::<Option<_>>()?;
    let b: Vec<i64> = want.split_whitespace().map(|x| x.parse().ok()).collect::<Option<_>>()?;
    (a.len() == b.len() && !a.is_empty()).then(|| a.iter().zip(&b).map(|(x, y)| (*x).max(*y).to_string()).collect::<Vec<_>>().join(" "))
}

/// The values the kernel keeps until the next reboot, refusing any other (EPERM, which would undo the
/// whole plan): the strictest ones, so a profile leaves them. (bpf_unpriv_handler in
/// kernel/bpf/syscall.c, yama_dointvec_minmax in security/yama/yama_lsm.c.)
fn kept_until_reboot(id: &str, now: &str) -> Option<String> {
    matches!((id, norm(now).as_str()), ("kernel.unprivileged_bpf_disabled", "1") | ("kernel.yama.ptrace_scope", "3")).then(|| format!("{id} is {}, which the kernel keeps until the next reboot: left as it is", norm(now)))
}

/// Several settings in one plan (one preview, one rollback): each is built on the writes of the
/// ones before it, and writes to one file become one write. A per-disk setting is set on every
/// disk. Settings already at their value are skipped; it fails only when nothing would change,
/// or a value is refused.
pub fn set_many_plan(ctx: &Ctx, rows: &[Row], changes: &[(usize, String)], keep: bool, title: &str) -> Result<Plan, String> {
    let items: Vec<(&Row, String)> = changes.iter().flat_map(|(knob, value)| rows.iter().filter(move |r| r.knob == *knob).map(move |r| (r, value.clone()))).collect();
    set_rows_plan(ctx, &items, keep, title)
}

/// The suggestions in one plan, each on its own row (a per-disk suggestion on its disk).
pub fn suggestions_plan(ctx: &Ctx, rows: &[Row], picked: &[Suggestion], title: &str) -> Result<Plan, String> {
    let items: Vec<(&Row, String)> = picked.iter().filter_map(|s| rows.iter().find(|r| r.knob == s.knob && r.dev == s.dev).map(|r| (r, s.want.clone()))).collect();
    set_rows_plan(ctx, &items, true, title)
}

/// The plan for (row, value) pairs; see `set_many_plan`.
fn set_rows_plan(ctx: &Ctx, items: &[(&Row, String)], keep: bool, title: &str) -> Result<Plan, String> {
    let mut plan = Plan::new(title.to_string(), "tuning");
    let mut same = Vec::new();
    for (row, value) in items {
        let Some(now) = &row.value else {
            plan.notes.push(format!("{}: not on this system, skipped", row.label()));
            continue;
        };
        if let Some(why) = kept_until_reboot(row.knob().id(), now).filter(|_| !meets(now, value)) {
            plan.notes.push(why);
            continue;
        }
        // tuned's ">N": raise to N, never lower
        let value = match value.trim().strip_prefix('>') {
            Some(_) if meets(now, value) => {
                same.push(row.label());
                continue;
            }
            // raised part by part; a value that isn't numbers takes the wanted one as it is
            Some(n) => raised(now, n).unwrap_or_else(|| n.trim().to_string()),
            None => first_available(value, &row.choices),
        };
        if norm(now) == norm(&value) && (!keep || row.boot.as_ref().is_some_and(|(v, _)| norm(v) == norm(&value))) {
            same.push(row.label());
            continue;
        }
        match set_plan(ctx, row, &value, keep) {
            Ok(p) => {
                ctx.absorb(&p);
                plan.steps.extend(p.steps);
                plan.after.extend(p.after);
                plan.notes.extend(p.notes);
            }
            Err(e) if e.ends_with("already") => same.push(row.label()),
            Err(e) => return Err(e),
        }
    }
    plan.after.dedup();
    if !same.is_empty() {
        plan.notes.push(format!("already set: {}", same.join(", ")));
    }
    if plan.steps.is_empty() {
        return Err("every setting is at that value already".into());
    }
    Ok(security::coalesce(plan))
}

/// Where saved profiles are kept, one NAME.conf each.
pub const PROFILE_DIR: &str = "/etc/ctrlpanel/profiles";

/// A set of values for some of the settings.
#[derive(Clone, Debug, PartialEq)]
pub struct Profile {
    /// Its name; a saved one is in PROFILE_DIR/NAME.conf.
    pub name: String,
    /// What it is for.
    pub about: String,
    /// Where its values come from (a URL), for the built-in ones.
    pub source: String,
    /// The file it is saved in; None for a built-in one.
    pub path: Option<String>,
    /// Setting (KNOBS index) and value.
    pub values: Vec<(usize, String)>,
    /// Lines that name no known setting.
    pub unknown: Vec<String>,
}

/// A profile file: `# about: ...` and `# source: ...` comments, then `setting = value` lines.
pub fn parse_profile(name: &str, path: Option<String>, text: &str) -> Profile {
    let mut p = Profile { name: name.to_string(), about: String::new(), source: String::new(), path, values: Vec::new(), unknown: Vec::new() };
    for line in text.lines().map(str::trim) {
        if let Some(c) = line.strip_prefix('#') {
            let c = c.trim();
            if let Some(a) = c.strip_prefix("about:") {
                p.about = a.trim().to_string();
            } else if let Some(a) = c.strip_prefix("source:") {
                p.source = a.trim().to_string();
            }
            continue;
        }
        let Some((k, v)) = line.split_once('=') else { continue };
        match knob_by_id(k) {
            Some(i) => {
                p.values.retain(|(j, _)| *j != i);
                p.values.push((i, norm(v)));
            }
            None => p.unknown.push(k.trim().to_string()),
        }
    }
    p
}

/// A profile's file content.
pub fn render_profile(p: &Profile) -> String {
    let mut s = format!("# ctrlpanel tuning profile: {}\n# about: {}\n", p.name, p.about);
    if !p.source.is_empty() {
        s.push_str(&format!("# source: {}\n", p.source));
    }
    s.push_str("# One setting per line: a sysctl key or transparent_hugepage / cpu_governor, = and the value.\n");
    for (i, v) in &p.values {
        s.push_str(&format!("{} = {v}\n", KNOBS[*i].id()));
    }
    s
}

/// A profile name that is safe as a file name: letters, digits, - and _, 1 to 40 of them.
pub fn valid_profile_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 40 && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// The built-in profiles, then the saved ones (sorted by name).
pub fn profiles(ctx: &Ctx) -> Vec<Profile> {
    let mut v: Vec<Profile> = BUILTIN.iter().map(|(name, about, source, vals)| Profile {
        name: name.to_string(),
        about: about.to_string(),
        source: source.to_string(),
        path: None,
        values: vals.iter().filter_map(|(k, val)| knob_by_id(k).map(|i| (i, val.to_string()))).collect(),
        unknown: Vec::new(),
    }).collect();
    let mut saved: Vec<Profile> = ctx
        .root
        .list(PROFILE_DIR)
        .into_iter()
        .filter_map(|f| f.strip_suffix(".conf").map(str::to_string))
        .filter(|n| valid_profile_name(n))
        .filter_map(|n| {
            let path = format!("{PROFILE_DIR}/{n}.conf");
            ctx.file(&path).map(|t| parse_profile(&n, Some(path), &t))
        })
        .collect();
    saved.sort_by(|a, b| a.name.cmp(&b.name));
    v.extend(saved);
    v
}

/// Save the current values of every setting this system has as profile `name`.
pub fn save_profile_plan(rows: &[Row], name: &str, about: &str) -> Result<Plan, String> {
    if !valid_profile_name(name) {
        return Err("a profile name is letters, digits, - and _ (at most 40)".into());
    }
    let p = Profile {
        name: name.to_string(),
        about: if about.is_empty() { "saved from this system's values".into() } else { about.to_string() },
        source: String::new(),
        path: None,
        // per-disk settings are kept per disk (udev), not in profiles
        values: rows.iter().filter(|r| r.dev.is_none()).filter_map(|r| r.value.clone().map(|v| (r.knob, v))).collect(),
        unknown: Vec::new(),
    };
    let path = format!("{PROFILE_DIR}/{name}.conf");
    let mut plan = Plan::new(format!("Save tuning profile {name}"), "tuning");
    plan.steps.push(Step::Mkdir { path: "/etc/ctrlpanel".into(), mode: 0o755 });
    plan.steps.push(Step::Mkdir { path: PROFILE_DIR.into(), mode: 0o755 });
    plan.steps.push(Step::Write { path, content: render_profile(&p), mode: 0o644 });
    Ok(plan)
}

/// Apply a profile: every setting it names that differs, in one plan.
pub fn apply_profile_plan(ctx: &Ctx, rows: &[Row], p: &Profile, keep: bool) -> Result<Plan, String> {
    let mut plan = set_many_plan(ctx, rows, &p.values, keep, &format!("Apply tuning profile {}{}", p.name, if keep { " (now and at boot)" } else { " (until reboot)" }))?;
    if !p.unknown.is_empty() {
        plan.notes.push(format!("not known here, skipped: {}", p.unknown.join(", ")));
    }
    Ok(plan)
}

/// What the suggestions look at: which programs run, the hardware, the kind of machine.
#[derive(Clone, Debug, Default)]
pub struct Facts {
    /// Running programs' names (/proc/PID/comm).
    pub procs: std::collections::BTreeSet<String>,
    /// Programs installed (found on PATH or as a desktop app).
    pub installed: std::collections::BTreeSet<String>,
    /// A battery is present (a laptop).
    pub battery: bool,
    /// The virtualization, when inside a VM or container (systemd-detect-virt).
    pub virt: Option<String>,
    /// Boots to a desktop (default target graphical.target).
    pub graphical: bool,
    /// TCP uses BBR.
    pub bbr: bool,
    /// More than one NUMA node.
    pub numa: bool,
    /// The running MongoDB's major version (from `mongod --version`), when it runs.
    pub mongo_major: Option<u32>,
    /// Connection tracking entries in use and the table size, when nf_conntrack is loaded.
    pub conntrack: Option<(u64, u64)>,
    /// Swap is on a zram device.
    pub zram: bool,
    /// zswap is on.
    pub zswap: bool,
    /// vm.swappiness now.
    pub swappiness: Option<i64>,
    /// Each whole disk and whether it spins (queue/rotational).
    pub rotational: std::collections::BTreeMap<String, bool>,
    /// What strict overcommit would allow in all, and what is committed now, in bytes.
    pub commit: Option<Commit>,
}

/// The memory programs have reserved, against the most that vm.overcommit_memory 2 allows: overcommit_ratio
/// (50) percent of RAM plus swap, unless changed. The kernel works the limit out in every mode
/// (/proc/meminfo, CommitLimit and Committed_AS; mm/util.c, __vm_enough_memory).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Commit {
    /// CommitLimit, in bytes.
    pub limit: u64,
    /// Committed_AS, in bytes.
    pub used: u64,
}

impl Commit {
    /// From /proc/meminfo; None where it doesn't say.
    pub fn read(root: &Root) -> Option<Commit> {
        let t = root.read_string("/proc/meminfo")?;
        let kb = |k: &str| t.lines().find_map(|l| l.strip_prefix(k)?.trim_start_matches(':').split_whitespace().next()?.parse::<u64>().ok());
        Some(Commit { limit: kb("CommitLimit")? * 1024, used: kb("Committed_AS")? * 1024 })
    }

    /// Both numbers, in words.
    pub fn says(self) -> String {
        format!("{} is committed now, and strict overcommit allows {} here", crate::util::fmt_bytes(self.used), crate::util::fmt_bytes(self.limit))
    }

    /// Why vm.overcommit_memory can't be 2 here, when it can't: at the limit already, every new program
    /// and every reservation fails, the one that would set it back included.
    pub fn refusal(self) -> Option<String> {
        (self.used >= self.limit).then(|| format!("vm.overcommit_memory = 2 would stop every program from starting, a rollback's too: {}. Add swap or raise vm.overcommit_ratio first", self.says()))
    }
}

impl Facts {
    /// What a running system shows.
    pub fn gather(root: &Root) -> Facts {
        let mut f = Facts::default();
        for pid in root.list("/proc").into_iter().filter(|n| n.chars().all(|c| c.is_ascii_digit())) {
            if let Some(c) = root.read_string(&format!("/proc/{pid}/comm")) {
                f.procs.insert(c.trim().to_string());
            }
        }
        for b in root.list("/sys/class/power_supply") {
            if root.read_string(&format!("/sys/class/power_supply/{b}/type")).is_some_and(|t| t.trim() == "Battery") {
                f.battery = true;
            }
        }
        if root.is_real() && crate::util::which("systemd-detect-virt") {
            let o = crate::util::run(&["systemd-detect-virt"]);
            let v = o.out.trim().to_string();
            if !v.is_empty() && v != "none" {
                f.virt = Some(v);
            }
        }
        if root.is_real() && crate::util::which("systemctl") {
            f.graphical = crate::util::run(&["systemctl", "get-default"]).out.trim() == "graphical.target";
        }
        f.bbr = root.read_string("/proc/sys/net/ipv4/tcp_congestion_control").is_some_and(|v| v.trim() == "bbr");
        f.numa = root.stat("/sys/devices/system/node/node1").is_some();
        let n = |p: &str| root.read_string(p).and_then(|v| v.trim().parse::<u64>().ok());
        f.conntrack = n("/proc/sys/net/netfilter/nf_conntrack_count").zip(n("/proc/sys/net/netfilter/nf_conntrack_max"));
        f.zram = root.read_string("/proc/swaps").is_some_and(|t| t.lines().any(|l| l.starts_with("/dev/zram")));
        f.zswap = root.read_string("/sys/module/zswap/parameters/enabled").is_some_and(|v| v.trim() == "Y");
        f.commit = Commit::read(root);
        f.swappiness = root.read_string("/proc/sys/vm/swappiness").and_then(|v| v.trim().parse().ok());
        for d in block_devices(root) {
            let rot = root.read_string(&format!("/sys/block/{d}/queue/rotational")).is_some_and(|v| v.trim() == "1");
            f.rotational.insert(d, rot);
        }
        if root.is_real() && f.procs.contains("mongod") && crate::util::which("mongod") {
            f.mongo_major = parse_mongo_major(&crate::util::run(&["mongod", "--version"]).out);
        }
        // the search engines run as java: their install folders tell they are here
        for (name, dir) in [("elasticsearch", "/usr/share/elasticsearch"), ("opensearch", "/usr/share/opensearch")] {
            if root.stat(dir).is_some_and(|m| m.is_dir) {
                f.installed.insert(name.to_string());
            }
        }
        for b in ["code", "codium", "idea", "pycharm", "webstorm", "goland", "clion", "rider", "phpstorm", "steam", "lutris", "heroic", "docker", "podman", "kubelet", "redis-server", "mongod", "elasticsearch", "opensearch", "postgres", "mysqld", "mariadbd", "nginx", "haproxy", "wg"] {
            if root.is_real() && crate::util::which(b) {
                f.installed.insert(b.to_string());
            }
        }
        f
    }

    /// Whether any of these programs runs (or, with `installed`, is installed).
    pub fn any(&self, names: &[&str], installed: bool) -> Option<String> {
        names.iter().find(|n| self.procs.contains(**n) || (installed && self.installed.contains(**n))).map(|n| n.to_string())
    }
}

/// The major version in `mongod --version` output ("db version v8.0.4" is 8).
pub fn parse_mongo_major(out: &str) -> Option<u32> {
    out.lines().find_map(|l| l.trim().strip_prefix("db version v"))?.split('.').next()?.parse().ok()
}

/// A suggested value for a setting, with why and the source of the advice.
#[derive(Clone, Debug)]
pub struct Suggestion {
    /// The setting, as its index in KNOBS.
    pub knob: usize,
    /// The value suggested.
    pub want: String,
    /// Why, in words: the evidence the rule fired on.
    pub why: String,
    /// Where the advice comes from (a URL).
    pub source: String,
    /// The disk, for a per-disk setting.
    pub dev: Option<String>,
}

/// The suggestions for this system: each fires on evidence (a program that runs, a battery...)
/// and cites the advice it follows. Settings already at the suggested value are left out.
pub fn suggest(rows: &[Row], f: &Facts) -> Vec<Suggestion> {
    let mut out: Vec<Suggestion> = Vec::new();
    let mut add = |id: &str, dev: Option<&str>, want: &str, why: String, source: &str, cmp: Cmp| {
        let Some(i) = knob_by_id(id) else { return };
        let Some(row) = rows.iter().find(|r| r.knob == i && r.dev.as_deref() == dev) else { return };
        let Some(now) = &row.value else { return };
        let num = |s: &str| s.trim().parse::<i64>().ok();
        // a value that isn't a number (or a want that isn't) can't be compared: counted as met
        let met = match cmp {
            Cmp::Eq => norm(now) == norm(want),
            Cmp::AtLeast => num(now).zip(num(want)).is_none_or(|(a, b)| a >= b),
            Cmp::AtMost => num(now).zip(num(want)).is_none_or(|(a, b)| a <= b),
            Cmp::Unless(bad) => norm(now) != bad,
        };
        if !met && !out.iter().any(|s| s.knob == i && s.dev == row.dev) {
            out.push(Suggestion { knob: i, want: want.to_string(), why, source: source.to_string(), dev: row.dev.clone() });
        }
    };
    for r in RULES {
        if let Some(why) = (r.when)(f) {
            add(r.id, None, r.want, why, r.source, r.cmp);
        }
    }
    // a connection table more than 80% full drops new connections when it fills: double it
    if let Some((count, max)) = f.conntrack
        && max > 0
        && count * 10 >= max * 8
    {
        let want = (max * 2).to_string();
        add("net.netfilter.nf_conntrack_max", None, &want, format!("{count} of {max} connection tracking entries in use: new connections are dropped once it is full"), CONNTRACK, Cmp::AtLeast);
        add("net.netfilter.nf_conntrack_buckets", None, &want, "the hash table grows with the table so lookups stay short (the kernel's default keeps them equal)".into(), CONNTRACK, Cmp::AtLeast);
    }
    // the scheduler that suits the disk: a spinning disk without one, an NVMe disk with bfq
    let io = "https://documentation.suse.com/sles/15-SP6/html/SLES-all/cha-tuning-io.html";
    for r in rows.iter().filter(|r| r.knob().id() == "io_scheduler") {
        let (Some(dev), Some(now)) = (&r.dev, &r.value) else { continue };
        let rot = f.rotational.get(dev).copied().unwrap_or(false);
        let has = |c: &str| r.choices.iter().any(|x| x == c);
        // a virtual disk reports itself rotational whatever backs it (virtio-blk does by default), so
        // in a VM the flag says nothing about seeks
        if rot && f.virt.is_none() && now == "none" && has("mq-deadline") {
            add("io_scheduler", Some(dev), "mq-deadline", format!("{dev} is a spinning disk with no scheduler: mq-deadline orders requests to cut seeks"), io, Cmp::Eq);
        } else if !rot && dev.starts_with("nvme") && now == "bfq" && has("none") {
            add("io_scheduler", Some(dev), "none", format!("{dev} is an NVMe disk: bfq costs CPU on every request, and the drive orders them itself"), io, Cmp::Eq);
        }
    }
    out
}

/// How a rule's value is met: the same value; at least or at most that number (a limit is only
/// ever raised, never lowered); or anything but one value (which is when it fires).
#[derive(Clone, Copy, Debug)]
pub enum Cmp {
    /// Met when the value is exactly this one.
    Eq,
    /// Met when the number is this or more (a higher limit is left alone).
    AtLeast,
    /// Met when the number is this or less.
    AtMost,
    /// Met unless the value is the one given here (the value the rule fires on).
    Unless(&'static str),
}

/// A suggestion rule: when it applies (and why, in words), the setting and value, and the
/// advice it follows.
pub struct Rule {
    /// The setting, by sysctl key or /sys id (see `knob_by_id`).
    pub id: &'static str,
    /// The value suggested.
    pub want: &'static str,
    /// How the value now is compared with `want`.
    pub cmp: Cmp,
    /// Whether it applies here: why, in words, when the evidence is found; else None.
    pub when: fn(&Facts) -> Option<String>,
    /// Where the advice comes from (a URL).
    pub source: &'static str,
}

/// The rules, most specific first (the first rule for a setting wins). Each fires only on
/// evidence of the software whose advice it follows: advice conflicts between programs
/// (overcommit 1 for Redis and Kubernetes, 2 for PostgreSQL; huge pages off for Redis, on for
/// MongoDB 8), so nothing is suggested for software that isn't here.
pub const RULES: &[Rule] = &[
    // Kubernetes nodes route pod traffic
    Rule {
        id: "net.ipv4.ip_forward",
        want: "1",
        cmp: Cmp::Eq,
        when: |f| f.any(&["kubelet"], false).map(|_| "kubelet runs: Kubernetes nodes forward IPv4 between pods (most CNIs set this, some don't)".into()),
        source: "https://kubernetes.io/docs/setup/production-environment/container-runtimes/",
    },
    // Redis: background saves fork, and fail without overcommit
    Rule {
        id: "vm.overcommit_memory",
        want: "1",
        cmp: Cmp::Eq,
        when: |f| f.any(&["redis-server", "kubelet"], false).map(|p| if p == "kubelet" { "kubelet runs: it expects overcommit 1 (setupKernelTunables)".to_string() } else { "Redis runs: without overcommit a background save (fork) can fail".to_string() }),
        source: "https://redis.io/docs/latest/operate/oss_and_stack/management/admin/",
    },
    // PostgreSQL on a dedicated host (not with Redis, MongoDB or Kubernetes, which want 1), and only
    // where at most half of what it allows is committed: without much swap the limit is about half of the
    // memory, and a server that reaches it can't start a program, or a backend, any more
    Rule {
        id: "vm.overcommit_memory",
        want: "2",
        cmp: Cmp::Eq,
        when: |f| {
            let c = f.commit.filter(|c| c.used <= c.limit / 2)?;
            (f.any(&["postgres"], false).is_some() && f.any(&["redis-server", "mongod", "kubelet"], false).is_none() && !f.graphical).then(|| format!("PostgreSQL runs on what looks like a dedicated server: strict overcommit keeps the OOM killer off the postmaster ({})", c.says()))
        },
        source: "https://www.postgresql.org/docs/current/kernel-resources.html#LINUX-MEMORY-OVERCOMMIT",
    },
    Rule {
        id: "transparent_hugepage",
        want: "madvise",
        cmp: Cmp::Unless("always"),
        when: |f| f.any(&["redis-server"], false).map(|_| "Redis runs with huge pages always on: latency spikes and memory use on fork (Redis asks for madvise or never)".into()),
        source: "https://redis.io/docs/latest/operate/oss_and_stack/management/optimization/latency/",
    },
    Rule {
        id: "net.core.somaxconn",
        want: "511",
        cmp: Cmp::AtLeast,
        when: |f| f.any(&["redis-server"], false).map(|_| "Redis runs: its tcp-backlog (511) is cut down to somaxconn".into()),
        source: "https://github.com/redis/redis/blob/unstable/redis.conf",
    },
    // search engines map many files
    Rule {
        id: "vm.max_map_count",
        want: "1048576",
        cmp: Cmp::AtLeast,
        when: |f| f.any(&["elasticsearch"], true).map(|_| "Elasticsearch is here: it maps many index files (Elastic recommends 1048576 or more)".into()),
        source: "https://www.elastic.co/docs/deploy-manage/deploy/self-managed/vm-max-map-count",
    },
    Rule {
        id: "vm.max_map_count",
        want: "262144",
        cmp: Cmp::AtLeast,
        when: |f| f.any(&["opensearch"], true).map(|_| "OpenSearch is here: its bootstrap check wants at least 262144".into()),
        source: "https://docs.opensearch.org/latest/install-and-configure/install-opensearch/index/",
    },
    Rule {
        id: "vm.max_map_count",
        want: "131060",
        cmp: Cmp::AtLeast,
        when: |f| f.any(&["mongod"], false).map(|_| "MongoDB runs: its checklist starts large systems at 131060".into()),
        source: "https://www.mongodb.com/docs/manual/administration/production-checklist-operations/",
    },
    Rule {
        id: "vm.max_map_count",
        want: "1048576",
        cmp: Cmp::AtLeast,
        when: |f| f.any(&["steam", "steamwebhelper", "lutris", "heroic"], true).map(|_| "games are installed: some Windows games under Proton or Wine crash below it (Fedora, Ubuntu and Arch now ship 1048576)".into()),
        source: "https://archlinux.org/news/increasing-the-default-vmmax_map_count-value/",
    },
    Rule {
        id: "vm.swappiness",
        want: "1",
        cmp: Cmp::AtMost,
        when: |f| f.any(&["mongod"], false).map(|_| "MongoDB runs: its production notes ask for swappiness 1 (or 0)".into()),
        source: "https://www.mongodb.com/docs/manual/administration/production-notes/",
    },
    Rule {
        id: "vm.swappiness",
        want: "1",
        cmp: Cmp::AtMost,
        when: |f| f.any(&["elasticsearch"], true).map(|_| "Elasticsearch is here: swapping hurts its performance and stability (Elastic: swap off, or swappiness 1)".into()),
        source: "https://www.elastic.co/docs/deploy-manage/deploy/self-managed/setup-configuration-memory",
    },
    // editors and IDEs watch whole projects (5.11+ kernels scale the limit already: only raise)
    Rule {
        id: "fs.inotify.max_user_watches",
        want: "524288",
        cmp: Cmp::AtLeast,
        when: |f| f.any(&["code", "codium", "idea", "pycharm", "webstorm", "goland", "clion", "rider", "phpstorm"], true).map(|p| format!("{p} is here: large projects run out of file watches (VS Code asks for 524288)")),
        source: "https://code.visualstudio.com/docs/setup/linux",
    },
    // laptops: the hard-lockup detector costs power
    Rule {
        id: "kernel.nmi_watchdog",
        want: "0",
        cmp: Cmp::Eq,
        when: |f| (f.battery && f.virt.is_none()).then(|| "a laptop: the NMI watchdog wakes the CPU (powertop and TLP turn it off)".into()),
        source: "https://linrunner.de/tlp/settings/kernel.html",
    },
    // unattended servers come back after a panic
    Rule {
        id: "kernel.panic",
        want: "10",
        // only when it stays halted (0): any other value already reboots on its own
        cmp: Cmp::Unless("0"),
        when: |f| (!f.graphical && !f.battery).then(|| "a server: after a kernel panic it stays halted until someone resets it; 10 reboots it after 10 s (as Kubernetes nodes do)".into()),
        source: "https://docs.kernel.org/admin-guide/sysctl/kernel.html",
    },
    // BBR paces best with fq on busy servers
    Rule {
        id: "net.core.default_qdisc",
        want: "fq",
        cmp: Cmp::Eq,
        when: |f| (f.bbr && !f.graphical).then(|| "TCP uses bbr: Google's BBR notes say fq performs better on loaded servers".into()),
        source: "https://github.com/google/bbr/blob/master/Documentation/bbr-quick-start.md",
    },
    // clustered search engines must notice a dead node in seconds, not 15 minutes
    Rule {
        id: "net.ipv4.tcp_retries2",
        want: "5",
        cmp: Cmp::AtMost,
        when: |f| f.any(&["elasticsearch", "opensearch"], true).map(|p| format!("{p} is here: with 15 retries a dead cluster node takes about 15 minutes to notice (Elastic recommends 5)")),
        source: "https://www.elastic.co/docs/deploy-manage/deploy/self-managed/system-config-tcpretries",
    },
    Rule {
        id: "net.ipv4.tcp_keepalive_time",
        want: "120",
        cmp: Cmp::AtMost,
        when: |f| f.any(&["mongod", "mongos"], false).map(|p| format!("{p} runs: MongoDB recommends 120 seconds so idle connections aren't dropped silently by load balancers and firewalls")),
        source: "https://www.mongodb.com/docs/v8.0/administration/production-notes/",
    },
    Rule {
        id: "vm.zone_reclaim_mode",
        want: "0",
        cmp: Cmp::Eq,
        when: |f| (f.numa && f.any(&["mongod"], false).is_some()).then(|| "MongoDB runs on a NUMA machine: its production notes require zone reclaim off (and mongod started under numactl --interleave=all)".into()),
        source: "https://www.mongodb.com/docs/v8.0/administration/production-notes/",
    },
    // MongoDB 8.0's new TCMalloc wants huge pages on; 7.0 and older want them off
    Rule {
        id: "transparent_hugepage",
        want: "always",
        cmp: Cmp::Eq,
        when: |f| f.mongo_major.filter(|m| *m >= 8).map(|m| format!("MongoDB {m} runs: from 8.0 MongoDB asks for transparent huge pages on (its TCMalloc uses them)")),
        source: "https://www.mongodb.com/docs/v8.0/administration/production-notes/",
    },
    Rule {
        id: "transparent_hugepage",
        want: "never",
        cmp: Cmp::Eq,
        when: |f| f.mongo_major.filter(|m| *m < 8).map(|m| format!("MongoDB {m} runs: 7.0 and older ask for transparent huge pages off")),
        source: "https://www.mongodb.com/docs/v7.0/administration/production-notes/",
    },
    // zswap in front of zram compresses everything twice
    Rule {
        id: "zswap",
        want: "N",
        cmp: Cmp::Eq,
        when: |f| (f.zram && f.zswap).then(|| "swap is on zram and zswap is on: pages are compressed twice (zswap only helps in front of a swap disk)".into()),
        source: "https://wiki.archlinux.org/title/Zram",
    },
    // swappiness above 100 assumes swap that is as fast as RAM (zram or zswap)
    Rule {
        id: "vm.swappiness",
        want: "60",
        cmp: Cmp::AtMost,
        when: |f| (f.swappiness.is_some_and(|v| v > 100) && !f.zram && !f.zswap).then(|| "swappiness is above 100 but swap is a disk (no zram or zswap): the kernel docs reserve values over 100 for in-memory swap".into()),
        source: "https://docs.kernel.org/admin-guide/sysctl/vm.html",
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bracketed_values() {
        assert_eq!(parse_bracketed("always [madvise] never\n"), ("madvise".to_string(), vec!["always".into(), "madvise".into(), "never".into()]));
        assert_eq!(parse_bracketed("schedutil\n"), ("schedutil".to_string(), vec![]));
    }

    #[test]
    fn every_knob_is_well_formed() {
        let mut names = std::collections::BTreeSet::new();
        for k in KNOBS {
            assert!(names.insert(k.name), "duplicate {}", k.name);
            assert!(k.doc.starts_with("https://"), "{}", k.name);
            assert!(k.choices.len() <= 6, "{}: too many choices for the form", k.name);
            if !k.choices.is_empty() && k.default.chars().all(|c| c.is_ascii_digit()) {
                assert!(k.choices.contains(&k.default), "{}: default not among the choices", k.name);
            }
        }
    }

    #[test]
    fn profile_round_trip() {
        let p = parse_profile("web", None, "# about: front end\n# source: https://x\nvm.swappiness = 10\nnet/core/somaxconn=8192\ntransparent_hugepage = madvise\nbogus.key = 1\n");
        assert_eq!(p.about, "front end");
        assert_eq!(p.unknown, vec!["bogus.key".to_string()]);
        assert_eq!(p.values.len(), 3);
        let again = parse_profile("web", None, &render_profile(&p));
        assert_eq!(again.values, p.values);
        assert!(valid_profile_name("db-1_x") && !valid_profile_name("../x") && !valid_profile_name(""));
        assert_eq!(first_available("schedutil|ondemand|powersave", &["performance".into(), "powersave".into()]), "powersave");
        assert_eq!(first_available("schedutil|ondemand", &[]), "schedutil");
        // every built-in value names a known setting, and one it takes (each alternative of a|b)
        for (name, _, src, vals) in BUILTIN {
            assert!(src.starts_with("https://"), "{name}");
            for (k, v) in *vals {
                let i = knob_by_id(k).unwrap_or_else(|| panic!("{name}: {k}"));
                let ch = KNOBS[i].choices;
                // (">N", at least N, by its number)
                for alt in v.strip_prefix('>').unwrap_or(v).split('|') {
                    assert!(ch.is_empty() || ch.contains(&alt), "{name}: {k} = {alt} isn't one of {ch:?}");
                    assert!(!alt.is_empty() && alt.chars().all(|c| c.is_ascii_alphanumeric() || " _-+.>".contains(c)), "{name}: {k} = {alt}");
                }
            }
        }
        let f = Facts { virt: Some("kvm".into()), ..Facts::default() };
        assert_eq!(recommended(&f), "virtual-guest");
        assert_eq!(recommended(&Facts { virt: Some("docker".into()), ..Facts::default() }), "throughput-performance");
        assert_eq!(recommended(&Facts { graphical: true, ..Facts::default() }), "balanced");
    }

    fn row(id: &str, v: &str) -> Row {
        Row { knob: knob_by_id(id).unwrap(), value: Some(v.into()), choices: vec![], boot: None, dev: None, default: None }
    }

    #[test]
    fn suggestions_fire_on_evidence_only() {
        let rows = vec![row("vm.overcommit_memory", "0"), row("transparent_hugepage", "always"), row("vm.max_map_count", "65530"), row("fs.inotify.max_user_watches", "1048576"), row("kernel.panic", "0"), row("kernel.nmi_watchdog", "1"), row("vm.swappiness", "60")];
        // a desktop with nothing special: nothing
        let desk = Facts { graphical: true, ..Facts::default() };
        assert!(suggest(&rows, &desk).is_empty(), "{:?}", suggest(&rows, &desk));
        // Redis: overcommit 1 and huge pages off always
        let mut f = desk.clone();
        f.procs.insert("redis-server".into());
        let s = suggest(&rows, &f);
        let got: Vec<(&str, &str)> = s.iter().map(|x| (KNOBS[x.knob].id(), x.want.as_str())).collect();
        assert_eq!(got, [("vm.overcommit_memory", "1"), ("transparent_hugepage", "madvise")]);
        // PostgreSQL with Redis: no overcommit 2 (they conflict)
        f.procs.insert("postgres".into());
        f.graphical = false;
        assert!(suggest(&rows, &f).iter().all(|x| x.want != "2"));
        // an IDE on a 5.11+ kernel that already allows 1048576: never lowered
        let mut ide = desk.clone();
        ide.installed.insert("code".into());
        assert!(suggest(&rows, &ide).is_empty());
        // a laptop: NMI watchdog off; not in a VM
        let lap = Facts { graphical: true, battery: true, ..Facts::default() };
        assert_eq!(suggest(&rows, &lap).len(), 1);
        let vm = Facts { battery: true, graphical: true, virt: Some("kvm".into()), ..Facts::default() };
        assert!(suggest(&rows, &vm).is_empty());
        // a server: reboot after a panic
        let srv = Facts::default();
        assert!(suggest(&rows, &srv).iter().any(|x| KNOBS[x.knob].id() == "kernel.panic" && x.want == "10"));
        // games: the map count is raised
        let mut g = desk.clone();
        g.installed.insert("steam".into());
        assert_eq!(suggest(&rows, &g).iter().map(|x| x.want.as_str()).collect::<Vec<_>>(), ["1048576"]);
        for r in RULES {
            assert!(knob_by_id(r.id).is_some() && r.source.starts_with("https://"), "{}", r.id);
        }
    }

    /// A machine where PostgreSQL runs, with this much memory committed of what strict overcommit
    /// would allow.
    fn postgres(tag: &str, committed_kb: u64) -> Root {
        let dir = std::env::temp_dir().join(format!("ctrlpanel-tn-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let root = Root(dir);
        root.write_atomic("/proc/4242/comm", b"postgres\n", 0o644, None).unwrap();
        root.write_atomic("/proc/sys/vm/overcommit_memory", b"0\n", 0o644, None).unwrap();
        root.write_atomic("/proc/meminfo", format!("MemTotal:       16473148 kB\nCommitLimit:     8236572 kB\nCommitted_AS:   {committed_kb} kB\n").as_bytes(), 0o644, None).unwrap();
        root
    }

    /// Strict overcommit where more is committed already than it allows: every new program would fail
    /// to start, a rollback's too. It was suggested for any server with PostgreSQL.
    #[test]
    fn strict_overcommit_only_where_there_is_room() {
        let suggested = |committed: u64| {
            let root = postgres("oc", committed);
            let ctx = Ctx::fake(root.clone(), crate::distro::Family::Debian, &[]);
            let s = suggest(&read(&ctx), &Facts::gather(&root)).into_iter().find(|s| KNOBS[s.knob].id() == "vm.overcommit_memory" && s.want == "2").map(|s| s.why);
            let _ = std::fs::remove_dir_all(&root.0);
            s
        };
        assert_eq!(suggested(11_711_212), None, "more than the limit");
        assert_eq!(suggested(6_000_000), None, "too close to it");
        let why = suggested(2_097_152).expect("plenty of room");
        assert!(why.contains("2.0 GiB") && why.contains("7.9 GiB"), "both numbers: {why}");
        // chosen by hand: refused where it can't work, said where it is close
        let set = |committed: u64| {
            let root = postgres("ocset", committed);
            let ctx = Ctx::fake(root.clone(), crate::distro::Family::Debian, &[]);
            let rows = read(&ctx);
            let r = set_plan(&ctx, rows.iter().find(|r| r.knob().id() == "vm.overcommit_memory").unwrap(), "2", true);
            let _ = std::fs::remove_dir_all(&root.0);
            r
        };
        let e = set(11_711_212).unwrap_err();
        assert!(e.contains("11.2 GiB") && e.contains("7.9 GiB"), "{e}");
        assert!(set(6_000_000).unwrap().notes.iter().any(|n| n.contains("5.7 GiB") && n.contains("7.9 GiB")));
    }

    /// The hardening profile never lowers: Debian and Ubuntu ship perf_event_paranoid 3 and 4, which it
    /// set to 2. A value the kernel keeps until the next reboot is left alone rather than fail the whole
    /// profile (the panel's own fix sets unprivileged_bpf_disabled to 1, and writing 2 then is refused).
    #[test]
    fn hardening_only_hardens() {
        let dir = std::env::temp_dir().join(format!("ctrlpanel-tn-kspp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let root = Root(dir.clone());
        for (k, v) in [("perf_event_paranoid", "4"), ("unprivileged_bpf_disabled", "1"), ("yama/ptrace_scope", "3"), ("dmesg_restrict", "0")] {
            root.write_atomic(&format!("/proc/sys/kernel/{k}"), format!("{v}\n").as_bytes(), 0o644, None).unwrap();
        }
        let ctx = Ctx::fake(root.clone(), crate::distro::Family::Debian, &[]);
        let all = profiles(&ctx);
        let kspp = all.iter().find(|p| p.name == "hardened-kspp").unwrap();
        let plan = apply_profile_plan(&ctx, &read(&ctx), kspp, true).unwrap();
        let t = format!("{:?}", plan.steps);
        assert!(t.contains("kernel.dmesg_restrict"), "{t}");
        for k in ["perf_event_paranoid", "unprivileged_bpf_disabled", "ptrace_scope"] {
            assert!(!t.contains(k), "{k}: {t}");
        }
        // lower than the profile's: raised
        root.write_atomic("/proc/sys/kernel/perf_event_paranoid", b"1\n", 0o644, None).unwrap();
        root.write_atomic("/proc/sys/kernel/unprivileged_bpf_disabled", b"0\n", 0o644, None).unwrap();
        let t = format!("{:?}", apply_profile_plan(&ctx, &read(&ctx), kspp, true).unwrap().steps);
        assert!(t.contains("kernel.perf_event_paranoid = 2") && t.contains("kernel.unprivileged_bpf_disabled = 2"), "{t}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A per-disk setting has a row per whole disk (loop and dm devices left out), its udev
    /// rule round-trips, and a set writes /sys now plus the rule; a spinning disk without a
    /// scheduler gets mq-deadline suggested.
    #[test]
    fn every_value_described() {
        // each sysctl offered as a choice has a meaning for every value it offers, and the
        // kernel's default is among them where it is a plain value
        for k in KNOBS.iter().filter(|k| !k.choices.is_empty()) {
            let Source::Sysctl(key) = k.source else { continue };
            let l = levels(key);
            for c in k.choices {
                assert!(l.iter().any(|(v, m)| v == c && m.len() > 3), "{key} = {c} has no meaning");
            }
            if k.default.chars().all(|c| c.is_ascii_digit() || c == '-') {
                assert!(k.choices.contains(&k.default), "{key}: default {} isn't a choice", k.default);
            }
        }
        // advice that only repeats the values is left out; advice that adds something stays
        let by = |key: &str| KNOBS.iter().find(|k| matches!(k.source, Source::Sysctl(s) if s == key)).unwrap();
        assert_eq!(advice(by("kernel.perf_event_paranoid")), None);
        assert!(advice(by("net.ipv4.ip_forward")).is_some_and(|a| a.contains("routers")));
        // and no meaning for a setting that isn't one
        for (key, _) in LEVELS {
            assert!(KNOBS.iter().any(|k| matches!(k.source, Source::Sysctl(s) if s == *key)), "{key} isn't a Tuning setting");
        }
    }

    #[test]
    fn value_off_the_list() {
        // Ubuntu's kernel: perf_event_paranoid 4, past the kernel's documented 2
        let dir = std::env::temp_dir().join(format!("ctrlpanel-tn-off-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let root = Root(dir.clone());
        root.write_atomic("/proc/sys/kernel/perf_event_paranoid", b"4\n", 0o644, None).unwrap();
        root.write_atomic("/sys/kernel/mm/transparent_hugepage/enabled", b"always [madvise] never\n", 0o644, None).unwrap();
        let ctx = Ctx::fake(root.clone(), crate::distro::Family::Debian, &[]);
        let rows = read(&ctx);
        let perf = rows.iter().find(|r| matches!(r.knob().source, Source::Sysctl("kernel.perf_event_paranoid"))).unwrap();
        assert_eq!(perf.value.as_deref(), Some("4"));
        // check names it as off the list but described; 9 would be undescribed
        let c = check(std::slice::from_ref(perf));
        assert!(c.len() == 1 && c[0].1 == "4" && c[0].2.contains("described"), "{c:?}");
        let mut odd = perf.clone();
        odd.value = Some("9".into());
        assert!(check(&[odd])[0].2.starts_with("no description"));
        // 4 again, or 3: allowed, with what it means first in the preview
        let p = set_plan(&ctx, perf, "4", true).unwrap();
        assert!(p.notes[0].starts_with("4: Ubuntu's kernels"), "{:?}", p.notes);
        let p = set_plan(&ctx, perf, "3", false).unwrap();
        assert!(p.notes[0].starts_with("3: Debian's and Ubuntu's kernels"), "{:?}", p.notes);
        // a number nobody documents: allowed, the kernel decides
        let p = set_plan(&ctx, perf, "7", false).unwrap();
        assert!(p.notes[0].contains("the kernel decides"), "{:?}", p.notes);
        // not a number: refused before anything runs
        assert!(set_plan(&ctx, perf, "max", false).unwrap_err().contains("a whole number"));
        // a /sys value must be one the kernel lists
        let thp = rows.iter().find(|r| r.knob().id() == "transparent_hugepage").unwrap();
        assert!(set_plan(&ctx, thp, "sometimes", false).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn per_disk_settings() {
        let dir = std::env::temp_dir().join(format!("ctrlpanel-tn-blk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let root = Root(dir.clone());
        for (d, sched, rot) in [("sda", "[none] mq-deadline bfq", "1"), ("nvme0n1", "[none] mq-deadline", "0"), ("loop0", "[none]", "0"), ("dm-0", "none", "0")] {
            root.write_atomic(&format!("/sys/block/{d}/queue/scheduler"), sched.as_bytes(), 0o644, None).unwrap();
            root.write_atomic(&format!("/sys/block/{d}/queue/rotational"), rot.as_bytes(), 0o644, None).unwrap();
            root.write_atomic(&format!("/sys/block/{d}/queue/read_ahead_kb"), b"128\n", 0o644, None).unwrap();
        }
        assert_eq!(block_devices(&root), vec!["nvme0n1".to_string(), "sda".into()]);
        let ctx = Ctx::fake(root.clone(), crate::distro::Family::Debian, &[]);
        let rows = read(&ctx);
        let io: Vec<&Row> = rows.iter().filter(|r| r.knob().id() == "io_scheduler").collect();
        assert_eq!(io.len(), 2);
        assert_eq!(io[1].label(), "I/O scheduler (sda)");
        assert_eq!(io[1].choices, vec!["none".to_string(), "mq-deadline".into(), "bfq".into()]);
        let plan = set_plan(&ctx, io[1], "mq-deadline", true).unwrap();
        let t = format!("{plan:?}");
        assert!(t.contains("KERNEL==\\\"sda\\\", ATTR{queue/scheduler}=\\\"mq-deadline\\\"") && t.contains("/sys/block/sda/queue/scheduler") && t.contains("udevadm"), "{t}");
        assert!(set_plan(&ctx, io[1], "kyber", true).is_err(), "not offered by this disk");
        let m = udev_lines("ACTION==\"add|change\", KERNEL==\"sda\", ATTR{queue/scheduler}=\"mq-deadline\"\n");
        assert_eq!(m.get(&("sda".to_string(), "queue/scheduler".to_string())).map(String::as_str), Some("mq-deadline"));
        // suggestions: sda spins and has none
        let mut f = Facts { graphical: true, ..Facts::default() };
        f.rotational.insert("sda".into(), true);
        f.rotational.insert("nvme0n1".into(), false);
        let sug = suggest(&rows, &f);
        assert_eq!(sug.len(), 1, "{sug:?}");
        assert_eq!((sug[0].dev.as_deref(), sug[0].want.as_str()), (Some("sda"), "mq-deadline"));
        let vm = Facts { virt: Some("kvm".into()), ..f.clone() };
        assert!(suggest(&rows, &vm).iter().all(|x| KNOBS[x.knob].id() != "io_scheduler"), "a VM's disk says it spins whatever backs it");
        let p = suggestions_plan(&ctx, &rows, &sug, "x").unwrap();
        assert!(format!("{p:?}").contains("/sys/block/sda/queue/scheduler") && !format!("{p:?}").contains("nvme0n1"));
        // profiles don't carry per-disk values
        let saved = save_profile_plan(&rows, "t", "").unwrap();
        assert!(!format!("{saved:?}").contains("io_scheduler"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// tuned's ">N" raises a lower value and leaves a higher one; the workload rules fire on
    /// their evidence (MongoDB by version, a nearly full conntrack table, swappiness over 100 on
    /// disk swap).
    #[test]
    fn at_least_values_and_workload_rules() {
        assert!(meets("4096", ">2048") && !meets("1024", ">2048") && meets("a  b", "a b"));
        assert_eq!(parse_mongo_major("db version v8.0.4\nBuild Info: {}\n"), Some(8));
        let rows = vec![row("transparent_hugepage", "madvise"), row("net.ipv4.tcp_keepalive_time", "7200"), row("vm.zone_reclaim_mode", "1"), row("net.netfilter.nf_conntrack_max", "65536"), row("net.netfilter.nf_conntrack_buckets", "65536"), row("vm.swappiness", "180"), row("net.ipv4.tcp_retries2", "15")];
        let mut f = Facts { graphical: true, ..Facts::default() };
        f.procs.insert("mongod".into());
        f.mongo_major = Some(8);
        f.numa = true;
        let got: Vec<(&str, String)> = suggest(&rows, &f).iter().map(|s| (KNOBS[s.knob].id(), s.want.clone())).collect();
        for want in [("transparent_hugepage", "always"), ("net.ipv4.tcp_keepalive_time", "120"), ("vm.zone_reclaim_mode", "0")] {
            assert!(got.iter().any(|(k, v)| *k == want.0 && v == want.1), "{want:?} in {got:?}");
        }
        f.mongo_major = Some(7);
        assert!(suggest(&rows, &f).iter().any(|s| KNOBS[s.knob].id() == "transparent_hugepage" && s.want == "never"));
        let g = Facts { conntrack: Some((60000, 65536)), swappiness: Some(180), graphical: true, ..Facts::default() };
        let got: Vec<(&str, String)> = suggest(&rows, &g).iter().map(|s| (KNOBS[s.knob].id(), s.want.clone())).collect();
        assert!(got.contains(&("net.netfilter.nf_conntrack_max", "131072".to_string())) && got.contains(&("vm.swappiness", "60".to_string())), "{got:?}");
        // with zram the high swappiness is what it is for
        let z = Facts { swappiness: Some(180), zram: true, graphical: true, ..Facts::default() };
        assert!(suggest(&rows, &z).is_empty());
        let e = Facts { installed: ["elasticsearch".to_string()].into(), graphical: true, ..Facts::default() };
        assert!(suggest(&rows, &e).iter().any(|s| KNOBS[s.knob].id() == "net.ipv4.tcp_retries2" && s.want == "5"));
    }

    /// The buffer cases follow ESnet's table; small products need nothing.
    #[test]
    fn bandwidth_delay_product() {
        let (b, c) = bdp_changes(1000, 10).unwrap();
        assert_eq!(b, 1_250_000);
        assert!(c.is_empty());
        let (b, c) = bdp_changes(10_000, 100).unwrap();
        assert_eq!(b, 125_000_000);
        assert_eq!(c[0], ("net.core.rmem_max", ">67108864".to_string()));
        assert_eq!(bdp_changes(40_000, 50).unwrap().1[2].1, ">4096 87380 67108864");
        // each part only raised
        assert_eq!(raised("4096 131072 6291456", "4096 87380 33554432").as_deref(), Some("4096 131072 33554432"));
        assert!(meets("4096 131072 67108864", ">4096 87380 33554432") && !meets("4096 131072 6291456", ">4096 87380 33554432"));
        assert!(raised("cubic", "1").is_none());
        assert_eq!(bdp_changes(100_000, 200).unwrap().1[0].1, ">2147483647");
        assert!(bdp_changes(0, 10).is_err() && bdp_changes(10, 0).is_err());
        for (k, _) in bdp_changes(10_000, 100).unwrap().1 {
            assert!(knob_by_id(k).is_some(), "{k}");
        }
    }

    #[test]
    fn tmpfiles_round_trip() {
        let m = tmpfiles_lines("# x\nw /sys/kernel/mm/transparent_hugepage/enabled - - - - madvise\nw /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor - - - - performance\nd /run/x 0755 root root -\n");
        assert_eq!(m.get("/sys/kernel/mm/transparent_hugepage/enabled").map(String::as_str), Some("madvise"));
        assert_eq!(m.len(), 2);
    }

    /// nf_conntrack_max's default is the bucket count: equal is unchanged, larger is changed; a
    /// panic setting that already reboots isn't told to start rebooting.
    #[test]
    fn defaults_that_name_another_setting() {
        let mut rows = vec![row("net.netfilter.nf_conntrack_max", "262144"), row("net.netfilter.nf_conntrack_buckets", "262144")];
        resolve_defaults(&mut rows);
        assert!(!rows[0].changed(), "max equal to the buckets is the default");
        rows[0].value = Some("524288".into());
        assert!(rows[0].changed());
        let srv = Facts::default();
        assert!(!suggest(&[row("kernel.panic", "1")], &srv).iter().any(|x| KNOBS[x.knob].id() == "kernel.panic"), "1 already reboots");
        assert!(suggest(&[row("kernel.panic", "0")], &srv).iter().any(|x| KNOBS[x.knob].id() == "kernel.panic"));
    }
}
