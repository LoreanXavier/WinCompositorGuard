// Table-driven checks for lane selection. Each case describes a CPU the way Windows reports
// cores and L3 caches (the format printed by `WinCompositorGuard.exe --dump-topology`), so a
// layout from a bug report can be pasted in as a new case. Only the 7800X3D case was captured
// from a real machine; the 125H case follows issue #9 and the rest follow the published core
// and cache counts of each CPU.
#include <cstdlib>

#include "../src/main.cpp"

namespace {

constexpr DWORD MB = 1024 * 1024;

std::vector<RawCoreEntry> cores;

// `count` cores with two logical processors each, starting at logical CPU `first`.
void add_smt_cores(int first, int count, BYTE effClass) {
    for (int i = 0; i < count; ++i) {
        cores.push_back({static_cast<DWORD_PTR>(0x3ULL << (first + 2 * i)), effClass});
    }
}

// `count` cores with one logical processor each, starting at logical CPU `first`.
void add_single_cores(int first, int count, BYTE effClass) {
    for (int i = 0; i < count; ++i) {
        cores.push_back({static_cast<DWORD_PTR>(1ULL << (first + i)), effClass});
    }
}

int failures = 0;

void expect_lane(const char* name, const std::vector<RawL3Domain>& l3, bool preferECore,
                 DWORD_PTR expectedLane, bool multiGroup = false) {
    const CpuTopology topo = build_cpu_topology(cores, l3, preferECore, multiGroup);
    DWORD_PTR full = 0;
    for (const auto& c : cores) full |= c.mask;
    const DWORD_PTR expectedWorkload = (expectedLane == full) ? full : (full & ~expectedLane);
    if (topo.interactiveLaneMask != expectedLane || topo.workloadLaneMask != expectedWorkload) {
        std::cerr << name << (preferECore ? " (prefer_e_core)" : "") << ": expected DWM lane 0x" << std::hex
                  << expectedLane << ", got 0x" << topo.interactiveLaneMask << " (workload 0x"
                  << topo.workloadLaneMask << ")" << std::dec << '\n';
        ++failures;
    }
}

void expect(bool condition, const char* message) {
    if (condition) return;
    std::cerr << message << '\n';
    ++failures;
}

void test_amd() {
    // Ryzen 7 7800X3D: 8 cores / 16 threads, one 96 MB L3.
    cores.clear();
    add_smt_cores(0, 8, 0);
    expect_lane("7800X3D", {{0xFFFF, 96 * MB}}, false, 0xC000);
    expect_lane("7800X3D", {{0xFFFF, 96 * MB}}, true, 0xC000); // not hybrid, the option is ignored

    // Ryzen 9 7950X3D: V-Cache CCD0 (96 MB) + frequency CCD1 (32 MB). DWM goes to the last
    // core of the frequency CCD so every V-Cache core stays free.
    cores.clear();
    add_smt_cores(0, 16, 0);
    expect_lane("7950X3D", {{0xFFFF, 96 * MB}, {0xFFFF0000, 32 * MB}}, false, 0xC0000000);
    expect_lane("X3D with V-Cache on CCD1", {{0xFFFF, 32 * MB}, {0xFFFF0000, 96 * MB}}, false, 0xC000);
    {
        const auto topo = build_cpu_topology(cores, {{0xFFFF, 96 * MB}, {0xFFFF0000, 32 * MB}}, false, false);
        expect(topo.isAsymmetricX3d && topo.interactiveL3Mb == 32 && topo.vcacheL3Mb == 96,
               "7950X3D was not recognised as an asymmetric dual-CCD X3D");
    }

    // Ryzen 9 7950X: two equal CCDs, last core of CCD1.
    expect_lane("7950X", {{0xFFFF, 32 * MB}, {0xFFFF0000, 32 * MB}}, false, 0xC0000000);

    // Ryzen AI 9 HX 370 (Strix Point): 4 Zen 5 (16 MB L3) + 8 Zen 5c (8 MB L3). The different L3
    // sizes must not be read as a dual-CCD X3D.
    cores.clear();
    add_smt_cores(0, 4, 1);
    add_smt_cores(8, 8, 0);
    const std::vector<RawL3Domain> strix{{0xFF, 16 * MB}, {0xFFFF00, 8 * MB}};
    expect_lane("Strix Point", strix, false, 0xC0);
    expect_lane("Strix Point", strix, true, 0xC00000);
    expect(!build_cpu_topology(cores, strix, false, false).isAsymmetricX3d,
           "Strix Point was misread as a dual-CCD X3D");
}

void test_intel() {
    // Core i9-13900K: 8 P-cores with HT (CPUs 0-15) + 16 E-cores (CPUs 16-31), one shared L3.
    cores.clear();
    add_smt_cores(0, 8, 1);
    add_single_cores(16, 16, 0);
    expect_lane("13900K", {{0xFFFFFFFF, 36 * MB}}, false, 0xC000);
    expect_lane("13900K", {{0xFFFFFFFF, 36 * MB}}, true, 0x80000000);

    // Core Ultra 5 125H (Meteor Lake, issue #9): 4 P-cores with HT (CPUs 0-7), 8 Compute E-cores
    // (CPUs 8-15) and 2 SoC LP-E cores (CPUs 16-17). Windows reports the E and LP-E cores with
    // the same EfficiencyClass; only the Compute E-cores share the L3.
    cores.clear();
    add_smt_cores(0, 4, 1);
    add_single_cores(8, 8, 0);
    add_single_cores(16, 2, 0);
    expect_lane("125H", {{0xFFFF, 18 * MB}}, false, 0xC0);
    expect_lane("125H", {{0xFFFF, 18 * MB}}, true, 0x8000);
    // Without cache information the old tier rule is all that is left.
    expect_lane("125H without L3 data", {}, true, 0x20000);

    // The same chip if Windows reported three classes (P=2, E=1, LP-E=0).
    cores.clear();
    add_smt_cores(0, 4, 2);
    add_single_cores(8, 8, 1);
    add_single_cores(16, 2, 0);
    expect_lane("125H with three classes", {{0xFFFF, 18 * MB}}, true, 0x8000);

    // Core Ultra 7 258V (Lunar Lake): 4 P-cores without HT + 4 LP-E cores that have no L3 at all.
    // With no L3-backed efficiency core to prefer, the option falls back to the LP-E cores.
    cores.clear();
    add_single_cores(0, 4, 1);
    add_single_cores(4, 4, 0);
    expect_lane("258V", {{0xF, 12 * MB}}, false, 0x8);
    expect_lane("258V", {{0xF, 12 * MB}}, true, 0x80);
}

void test_isolation_disabled() {
    // Fewer than four physical cores: nothing is reserved.
    cores.clear();
    add_smt_cores(0, 2, 0);
    expect_lane("dual core", {{0xF, 8 * MB}}, false, 0xF);

    // More than one processor group: affinity masks would confine apps to group 0.
    cores.clear();
    add_smt_cores(0, 16, 0);
    expect_lane("multi-group", {{0xFFFFFFFF, 64 * MB}}, false, 0xFFFFFFFF, /*multiGroup=*/true);

    // A custom mask replaces the automatic choice, unless it would leave no workload CPUs.
    cores.clear();
    add_smt_cores(0, 8, 0);
    auto topo = build_cpu_topology(cores, {{0xFFFF, 96 * MB}}, false, false);
    apply_topology_override(topo, 0x3);
    expect(topo.interactiveLaneMask == 0x3 && topo.workloadLaneMask == 0xFFFC && topo.customOverride,
           "custom dwm_core_mask was not applied");
    topo = build_cpu_topology(cores, {{0xFFFF, 96 * MB}}, false, false);
    apply_topology_override(topo, 0xFFFF);
    expect(topo.interactiveLaneMask == 0xC000 && !topo.customOverride,
           "a custom mask covering every CPU was accepted");
}

} // namespace

int main() {
    test_amd();
    test_intel();
    test_isolation_disabled();
    if (failures) {
        std::cerr << failures << " topology check(s) failed.\n";
        return 1;
    }
    std::cout << "CPU topology checks passed.\n";
    return 0;
}
