#include <cstdlib>

#include "../src/main.cpp"

static void check(bool result, const char* message) {
    if (result) return;
    std::cerr << message << '\n';
    std::exit(1);
}

static void test_enter_and_exit() {
    // Probes arrive roughly every 2.85 s in low-overhead mode.
    StressGate gate;
    check(!gate.observe(true, 1000.0), "One bad probe cannot enter stressed mode");
    check(gate.observe(true, 3850.0), "Two bad probes spanning 1.5 s enter stressed mode");
    check(gate.observe(false, 6700.0), "One healthy probe keeps isolation on");
    check(gate.observe(false, 9550.0), "Two healthy probes shorter than the exit window keep isolation on");
    check(!gate.observe(false, 12400.0), "Sustained health leaves stressed mode");
}

static void test_no_flapping() {
    StressGate alternating;
    alternating.observe(true, 0.0);
    alternating.observe(false, 100.0);
    check(!alternating.observe(true, 200.0), "A healthy probe clears the bad streak");

    StressGate burst;
    burst.observe(true, 0.0);
    check(!burst.observe(true, 500.0), "Two bad probes inside 1.5 s are not enough");
    check(burst.observe(true, 1600.0), "The streak enters once it spans 1.5 s");
    burst.observe(false, 2000.0);
    check(burst.observe(true, 2100.0), "A bad probe restarts the healthy streak");
    burst.observe(false, 3000.0);
    check(burst.observe(false, 4000.0), "A short healthy streak stays stressed");
}

static void test_reset() {
    StressGate gate;
    gate.observe(true, 0.0);
    gate.observe(true, 2000.0);
    check(gate.stressed(), "Enter stressed mode before reset");
    gate.reset();
    check(!gate.stressed(), "Reset clears stressed mode");
    check(!gate.observe(true, 5000.0), "Reset clears the bad streak");
}

static void test_cpu_set_layout() {
    static_assert(sizeof(WCG_CPU_SET_INFORMATION) == 32, "CPU Set record must match SYSTEM_CPU_SET_INFORMATION");
    check(cpu_set_ids_for_mask(0).empty(), "An empty mask maps to no CPU Sets");
    if (!cpu_set_api().ok()) return;  // Windows 10+ only; older systems fall back to affinity masks
    const auto ids = cpu_set_ids_for_mask(1);
    check(ids.size() == 1, "Logical processor 0 maps to exactly one CPU Set");
}

int main() {
    test_enter_and_exit();
    test_no_flapping();
    test_reset();
    test_cpu_set_layout();
}
