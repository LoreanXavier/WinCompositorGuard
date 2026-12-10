#include <cstdlib>

#include "../src/main.cpp"

static void check(bool result, const char* message) {
    if (result) return;
    std::cerr << message << '\n';
    std::exit(1);
}

static ProcSample compositor(DWORD sessionId, uint32_t pid, uint64_t created,
                             uint32_t tid, int64_t cpuTime) {
    ProcSample process{};
    process.pid = pid;
    process.sessionId = sessionId;
    process.creationTime = created;
    process.lowerName = L"dwm.exe";
    ThreadSample thread{};
    thread.tid = tid;
    thread.creationTime = created + 1;
    thread.totalTime100ns = cpuTime;
    process.threads.emplace(tid, thread);
    return process;
}

static void test_selection_and_cpu() {
    const ProcessSamples before{
        {100, compositor(1, 100, 1000, 101, 100)},
        {200, compositor(2, 200, 2000, 201, 100)}
    };
    auto after = before;
    after.at(100).threads.at(101).totalTime100ns += 9000000;
    after.at(200).threads.at(201).totalTime100ns += 10000000;
    const auto* local = find_local_dwm(after, 1);
    check(local && local->pid == 100, "Select the DWM in the guard's session");
    check(!find_local_dwm(after, 0) && !find_local_dwm(after, 3),
          "Reject session 0 or a missing local compositor");

    const auto cpu = sample_dwm_cpu(find_local_dwm(before, 1), local, 1.0);
    check(cpu.hotThread == DwmThread{{1, 100, 1000}, 101, 1001} && cpu.hotThreadPct == 90.0,
          "The hotter thread in another session must never contribute to recovery");

    auto replacement = *local;
    ++replacement.creationTime;
    check(!sample_dwm_cpu(find_local_dwm(before, 1), &replacement, 1.0).hotThread.tid,
          "Reject a reused PID");
    replacement = *local;
    ++replacement.threads.at(101).creationTime;
    check(!sample_dwm_cpu(find_local_dwm(before, 1), &replacement, 1.0).hotThread.tid,
          "Reject a reused TID");

    after.emplace(300, compositor(1, 300, 3000, 301, 100));
    check(!find_local_dwm(after, 1), "Reject ambiguous same-session compositors");
}

static void test_elapsed_time() {
    const DwmThread thread{{1, 100, 1000}, 101, 1001};
    for (double interval : {250.0, 1000.0, 3000.0}) {
        DwmStall stall;
        for (double t = 0.0; t <= 12000.0; t += interval) {
            const double end = t + 200.0;
            check(stall.observe(thread, true, t, end, end, 12.0) == (t == 12000.0),
                  "Require the duration at every probe cadence");
        }
    }

    DwmStall stall;
    check(!stall.observe(thread, true, 0, 200, 200, 0.1), "One long probe cannot trigger recovery");
    check(!stall.observe(thread, true, 0, 200, 400, 0.1), "A cached probe cannot trigger recovery");
    check(stall.observe(thread, true, 1100, 1300, 1300, 0.1), "Honor a non-default duration");
}

static void test_resets() {
    const DwmThread thread{{1, 100, 1000}, 101, 1001};
    for (const auto& changedThread : {DwmThread{},
            DwmThread{{2, 100, 1000}, 101, 1001},
            DwmThread{{1, 100, 2000}, 101, 1001},
            DwmThread{{1, 100, 1000}, 102, 1001},
            DwmThread{{1, 100, 1000}, 101, 2001}}) {
        DwmStall stall;
        stall.observe(thread, true, 0, 200, 200, 3.0);
        stall.observe(thread, true, 1500, 1700, 1700, 3.0);
        check(!stall.observe(changedThread, true, 3000, 3200, 3200, 3.0),
              "Uncertainty or an identity change discards accumulated evidence");
    }

    DwmStall stall;
    stall.observe(thread, true, 0, 200, 200, 3.0);
    stall.observe(thread, false, 1500, 1700, 1700, 3.0);
    check(!stall.observe(thread, true, 3000, 3200, 3200, 3.0),
          "One healthy probe clears the streak");
    check(!stall.observe(thread, true, 6100, 6300, 11000, 3.0), "Reject stale data");
    check(!stall.observe(thread, true, 11000, 11200, 11200, 3.0), "Stale data clears the streak");
    check(!stall.observe(thread, true, 16000, 16200, 16200, 3.0), "A probe gap clears the streak");
    check(stall.observe(thread, true, 19000, 19200, 19200, 3.0),
          "A fresh streak can reach the duration after a gap");
}

static void test_handle_validation() {
    const auto pid = GetCurrentProcessId();
    DWORD sessionId = 0;
    FILETIME created{}, exited{}, kernel{}, user{};
    check(ProcessIdToSessionId(pid, &sessionId) &&
          GetProcessTimes(GetCurrentProcess(), &created, &exited, &kernel, &user),
          "Read the stand-in process identity");
    DwmProcess process{sessionId, pid, filetime_ticks(created)};
    check(!matches_dwm_process(GetCurrentProcess(), process),
          "Reject a process whose image is not the Windows compositor");

    check(GetThreadTimes(GetCurrentThread(), &created, &exited, &kernel, &user) != FALSE,
          "Read the stand-in thread creation time");
    DwmThread thread{process, GetCurrentThreadId(), filetime_ticks(created)};
    check(matches_dwm_thread(GetCurrentThread(), thread), "Validate the exact thread instance");
    ++thread.creationTime;
    check(!matches_dwm_thread(GetCurrentThread(), thread), "Reject a different thread instance");
    --thread.creationTime;
    ++thread.process.pid;
    check(!matches_dwm_thread(GetCurrentThread(), thread), "Reject a thread with the wrong owner");
}

static void test_heal_backoff() {
    const double minute = 60000.0;
    const double base = minute;
    HealBackoff backoff;
    check(backoff.on_heal(0.0, base) == base && backoff.level() == 0,
          "The first heal uses the base cooldown");
    check(backoff.on_heal(3 * minute, base) == 2 * base && backoff.level() == 1,
          "A relapse soon after a heal doubles the cooldown");
    check(backoff.on_heal(8 * minute, base) == 4 * base && backoff.level() == 2,
          "Each further relapse doubles it again");
    const double quietUntil = 8 * minute + 4 * base + HealBackoff::RELAPSE_WINDOW_MS;
    check(backoff.on_heal(quietUntil, base) == base && backoff.level() == 0,
          "A long healthy stretch returns to the base cooldown");

    double now = quietUntil;
    double cooldown = base;
    for (int i = 0; i < 12; ++i) {
        now += cooldown + minute;
        cooldown = backoff.on_heal(now, base);
    }
    check(backoff.level() == HealBackoff::MAX_LEVEL && cooldown == base * (1 << HealBackoff::MAX_LEVEL),
          "The cooldown is capped");
}

int main() {
    test_heal_backoff();
    test_selection_and_cpu();
    test_elapsed_time();
    test_resets();
    test_handle_validation();
}
