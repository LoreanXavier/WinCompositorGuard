<div align="center">

# WinCompositorGuard

**A standalone Windows 10/11 daemon that stops mouse stutter, sluggish typing, and slow Alt-Tab under heavy CPU and GPU load.**

<a href="https://www.patreon.com/loreanxavier"><img src="https://img.shields.io/badge/Support%20on%20Patreon-F96854?style=for-the-badge&logo=patreon&logoColor=white" alt="Support on Patreon"></a>

![Platform](https://img.shields.io/badge/platform-Windows%2010%20%2F%2011%20x64-0078D6?style=for-the-badge&logo=windows&logoColor=white)
![Language](https://img.shields.io/badge/C%2B%2B20-Win32%20%2F%20NT%20%2F%20WDDM-2b2b2b?style=for-the-badge&logo=cplusplus&logoColor=white)
![Dependencies](https://img.shields.io/badge/dependencies-0-2ea043?style=for-the-badge)
![License](https://img.shields.io/badge/license-MIT-2b2b2b?style=for-the-badge)

**[Why Windows stalls](#why-windows-stalls-under-load) · [Measured results](#measured-results) · [How it works](#how-it-works) · [Install](#install) · [Uninstall](#uninstall) · [Configuration](#configuration) · [Safety and limits](#safety-and-limits) · [Building](#building-from-source) · [AI Disclosure](#ai-disclosure) · [Support](#support)**

</div>

WinCompositorGuard supports Intel Core and AMD Ryzen processors, including models without hybrid cores or 3D V-Cache. When core isolation is enabled, it selects a core automatically using the topology reported by Windows.

> [!IMPORTANT]
> **WinCompositorGuard is made by one person in their spare time.** If it fixed your stutter and you want to support further work on it, please consider supporting on [**Patreon**](https://www.patreon.com/loreanxavier).

<p align="center">
  <img src="docs/benchmark.svg" alt="Measured DwmFlush refresh rate, frame spikes, and dwm.exe CPU saturation before and after running WinCompositorGuard" width="880">
</p>

## What it does

Under mixed load (a DX12 game, screen capture or streaming, a background build, CUDA/AI inference, or a sensor monitor), Windows can drop desktop composition, cursor motion, typing animations, and Alt-Tab down to 2-15 FPS even when the GPU still has headroom. Registry tweaks and Windows Settings do not fix it because the bottleneck sits in runtime thread scheduling, WDDM GPU queue priority, and Desktop Window Manager (`dwm.exe`) saturation.

`WinCompositorGuard.exe` is a single native C++20 binary (~0.6 MB, static build, zero external DLLs, no Windhawk, no kernel driver, no DLL injection). It runs in the system tray or headless in the background, keeps a dedicated physical performance core clear for `dwm.exe` and input handling, raises `dwm.exe` to WDDM `REALTIME` GPU scheduling, demotes runaway time-critical (`Priority 15`) threads that spin on a core, protects shell and global input hook processes from being pushed to `Idle`, and can reset a leaked `dwm.exe` cleanly if it collapses.

## Why Windows stalls under load

When we profiled a Ryzen 7 7800X3D + RTX 3090 system (2560x1440 at 240 Hz) experiencing 2-3 FPS mouse stutter, delayed keystrokes, and frozen Alt-Tab under load, three simultaneous timings separated the real cause from guesswork:

| Probe | Measured Value (Before) | Meaning |
| --- | --- | --- |
| `IDXGIOutput::WaitForVBlank()` | `4.20 ms` (`238.2 Hz`) | Physical scanout and display VBlank were fine. |
| `D3D11_QUERY_EVENT` GPU fence | `0.46 ms` median (`2.75 ms` max) | The GPU command processor was responsive. |
| `DwmFlush()` | `14.74 ms` avg (`67.8 Hz`, `30.36 ms` max) | DWM could not finish a desktop frame inside a 4.16 ms VBlank window. |

Reading live kernel thread counters through `NtQuerySystemInformation(SystemProcessInformation)` exposed four overlapping failures that standard Windows settings cannot address:

1. **No hardware Multi-Plane Overlays (`IDXGIOutput2::SupportsOverlays = False`).** On Ampere GPUs running 1440p at 240 Hz with DSC, MPO hardware planes are disabled in hardware. Every window, overlay, Alt-Tab preview, and software cursor fallback passes through `dwm.exe`'s single main composition thread (`CPartitionVerticalBlankScheduler`).
2. **DWM main thread saturation and multi-day leak.** After 5 days of uptime alongside Windows Graphics Capture (WGC) and `WDA_EXCLUDEFROMCAPTURE` windows, `dwm.exe`'s Priority 16 render thread was pinned at `93-100.8%` of a full 7800X3D core (`495 MB` private bytes, `80,103 MB` reported dedicated GPU memory counter).
3. **Runaway `Priority >= 15` background threads.** A sensor utility (`HWiNFO64.exe`, `TID 9700`) had a stuck `Priority 15` (TimeCritical) thread burning `100.0%` of a second physical core for 16+ hours. Because `Priority 15` outranks normal apps and input hooks, it starved the rest of the desktop whenever CPU utilization hit 100%.
4. **Priority inversion on global input hooks and shell hosts.** Any app using `SetWindowsHookExW(WH_KEYBOARD_LL)` or `WH_MOUSE_LL` (push-to-talk clients, hotkey managers, mouse tools) receives every keystroke and mouse packet synchronously from `win32kbase.sys` on a `Priority 8` thread. When `Priority 15/16/26` threads saturate all cores (made worse by third-party RAM optimizers demoting `sihost.exe` to `Idle (4)`), the hook thread misses its wake-up window and input stalls up to `LowLevelHooksTimeout` (`300 ms`, ~3.3 FPS).

## Measured results

Same host (Windows 11 Pro 26200, Ryzen 7 7800X3D, RTX 3090, 2560x1440 @ 240 Hz, MPO disabled) under simultaneous DX12 game + WGC NVENC screen share + local Whisper CUDA + background Cargo build:

| Metric | Default Windows | With WinCompositorGuard | Change |
| --- | --- | --- | --- |
| `DwmFlush()` average | `14.74 ms` (`67.8 Hz`) | `4.19 ms` (`238.8 Hz`) | `3.52x` faster |
| `DwmFlush()` p95 / max | `25.16 ms` / `30.36 ms` | `5.40 ms` / `8.70 ms` | `3.49x` lower peak stall |
| `dwm.exe` hot compositor thread | `100.8%` of 1 core | `18.3%` of 1 core | `5.5x` lower CPU |
| `dwm.exe` private bytes | `495 MB` (leaked) | `153 MB` (post-heal) | `-69%` |
| Runaway `Priority 15` thread (`HWiNFO64`) | `100.0%` @ Prio 15 | Demoted to `BELOW_NORMAL` | Core reclaimed |
| `sihost.exe` base priority | `4` (`Idle`) | `8` (`Normal`) | Restored live |
| Daemon own overhead | - | `~0.01%` CPU, `~8 MB` RAM | Background |

These numbers come from one machine in a degraded state: five days of uptime, a leaked `dwm.exe`, and a sensor thread stuck at time-critical priority. That is the situation the guard was written for. A freshly booted, healthy system has much less to gain. Run `WinCompositorGuard.exe --once` before and after to see what it changes on yours.

## How it works

<p align="center">
  <img src="docs/architecture.svg" alt="WinCompositorGuard runtime CPU core lane partitioning and WDDM GPU priority architecture" width="880">
</p>

1. **Topology-aware physical core isolation.** On startup, `GetLogicalProcessorInformationEx(RelationProcessorCore)` and `RelationCache` (L3) map physical cores, `EfficiencyClass` tiers, and CCD cache domains:
   - **Dual-CCD Ryzen X3D (7900X3D / 7950X3D / 9900X3D / 9950X3D):** detects asymmetric L3 cache domains (32 MB vs 96 MB) and pins `dwm.exe` to the last physical core of the **non-X3D frequency CCD**, keeping 100% of 3D V-Cache cores untouched for games while giving DWM higher boost clocks.
   - **Symmetric multi-CCD Ryzen (5950X / 7950X / 9950X):** pins `dwm.exe` to the last core of CCD1 so the primary CPPC-preferred CCD0 stays uncontested.
   - **Single-CCD Ryzen (e.g. 7800X3D / 9800X3D):** selects the last physical core (`Core 7`, mask `0xC000`, CPUs 14-15 on an 8-core chip).
   - **Intel / AMD hybrid CPUs (12th Gen+ / Core Ultra / Ryzen AI):** selects the last P-core by default so 240 Hz+ composition stays off shared E-core clusters; set `prefer_e_core = 1` in `config.ini` to reserve an efficiency core instead. Windows can report Compute E-cores and SoC LP-E cores with the same `EfficiencyClass`, so the guard prefers efficiency cores that share the L3 cache. That skips the LP-E cores on Meteor Lake and Arrow Lake-H. Chips whose efficiency cores have no L3 at all (Lunar Lake) use those cores.
   - **P-cores without Hyper-Threading (Core Ultra 200S / 200V):** the reserved lane is a single logical CPU. If `dwm.exe` needs more room there, widen it with `dwm_core_mask`.
   - Automatically disables core isolation on `< 4` physical cores or `> 64`-thread multi-group workstations (Threadripper/EPYC) so multi-group apps are never confined to Group 0.

   Only the Ryzen 7 7800X3D layout has been run on the author's own hardware. The others are covered by regression tests written from each CPU's published core and cache layout ([`tests/cpu_topology.cpp`](tests/cpu_topology.cpp)), not from captures on real machines: 7950X3D, 7950X, Strix Point, 13900K, Core Ultra 5 125H and Core Ultra 7 258V. If the guard picks the wrong core on your CPU, run `WinCompositorGuard.exe --dump-topology` and paste the output into a [bug report](https://github.com/LoreanXavier/WinCompositorGuard/issues/new/choose). It contains only the core and cache layout and becomes a new test case.
2. **Dynamic workload classification.** Rather than relying on a hardcoded game list, a 1 Hz `NtQuerySystemInformation(5)` delta pass detects any non-OS process using `>= 12%` of a core or `>= 512 MB` private memory and confines it to `Cores 0..N-2` via `SetProcessAffinityMask`. Heavy games, browsers, capture tools, and AI runtimes stay off the compositor core automatically.
3. **WDDM kernel GPU priority enforcement.** Using `SeDebugPrivilege` and `gdi32.dll!D3DKMTSetProcessSchedulingPriorityClass`, the daemon sets `dwm.exe` to `D3DKMT_SCHEDULINGPRIORITYCLASS_REALTIME (5)` and caps unfocused background compute/transcode apps configured in `low_gpu_processes` (default: Python, Ollama, llama-server, FFmpeg, HandBrakeCLI) to `BELOW_NORMAL (1)`, automatically restoring them to `NORMAL (2)` when focused.
4. **Surgical runaway thread neutralizer.** Any non-OS thread (excluding `System`, `dwm.exe`, `csrss.exe`, `audiodg.exe`) sustaining `>= 65%` of a core at `Priority 15` (time-critical) for 2 consecutive ticks has only that thread lowered to `THREAD_PRIORITY_BELOW_NORMAL`. The parent application keeps running without locking a core. The app in the foreground is reported but never demoted, and the thread gets its original priority back on Pause or Exit. Priority 16 and above is left alone by default: that range is the realtime class and MMCSS-managed audio and video threads (Pro Audio runs at 23-26), where a busy thread is doing its job. Set `runaway_include_realtime = 1` to include it.
5. **Shell and input-hook anti-demotion + compiler governor.** Prevents core Windows shell/input processes (`sihost.exe`, `explorer.exe`, `TextInputHost.exe`, `ShellExperienceHost.exe`, `ctfmon.exe`) plus any user apps listed in `hook_protected_processes` from dropping below `NORMAL_PRIORITY_CLASS`, and sets compiler processes (`compiler_processes` in `config.ini`) to `IDLE_PRIORITY_CLASS` with `PROCESS_POWER_THROTTLING_EXECUTION_SPEED` (EcoQoS). Rules that need only a program's name, such as this one, apply when the program is first seen: right after the guard starts, and otherwise within about 0.1 second, because between the 1 Hz scans the guard asks Windows ten times a second for a list of process names. That list is an undocumented Windows query; where it is missing or does not look right, the 1 Hz scan finds new programs instead. A compiler that lives for less than about 0.1 second can still finish before it is noticed. While other work starves a build (see below), a new compiler is confined to the workload lane at once but throttled by its second scan only, so it cannot freeze halfway through starting up. The governor applies to every build, including one you are waiting on in the foreground, and EcoQoS slows builds on hybrid CPUs; set `throttle_compilers = 0` if build time matters more to you than a smooth desktop. An Idle process gets little or no CPU while other apps fill every core, so the guard watches for that: when a throttled compiler has work ready but got less than 10% of one CPU in the last second, and the build as a whole is behind, a few compiler processes (at most one per two CPUs of the workload lane) get their normal class back for a few seconds at a time. The build keeps moving under full load and DWM keeps its reserved core. Light apps stay smoother than without the guard, but less smooth than while the build was held back. Most of the cost falls on heavy apps that share the workload lane: while such a build runs they can be delayed as much as without the guard. On a PC without a reserved lane (such as one with 2 CPUs) that goes for every app. Windows hands an Idle priority class down to child processes, so a program started by a throttled build tool (`cargo run`, a test binary) is put back to its normal class as soon as it appears.
6. **Multi-monitor DWM collapse auto-heal.** A low-overhead background probe scans all active displays via `EnumDisplayDevicesW`, enumerates all DXGI adapters/outputs for VBlank and MPO telemetry (targeting the highest-refresh-rate display and auto-recovering after display hotplug/TDR), and reads the live DWM composition clock via `DwmGetCompositionTimingInfo`. On mixed refresh-rate setups (e.g. 60 Hz primary + 240 Hz secondary), stall detection compares `DwmFlush()` against the true DWM clock target so there are zero false alarms. Two-tier recovery triggers if consecutive probes show either a severe stall (`< 45%` of target clock with `>= 60%` hot-thread or `>= 75%` total DWM CPU for 12 seconds) or a sustained degraded spin/leak (`< 78%` of target clock with `>= 35%` hot-thread or `>= 45%` total DWM CPU for 15 seconds; healthy VRR/G-Sync stays well under 10% DWM CPU so it never false-triggers). By default (`auto_heal_mode = countdown`), a non-focus-stealing bottom-right toast warns before healing (`Auto-healing DWM in 10s...`) with **Heal Now** and **Cancel** buttons (120-second snooze on cancel, auto-dismiss if DWM recovers on its own), then verifies the local session's `dwm.exe` identity, restarts the compositor (~300 ms blink, open apps stay running), reapplies `REALTIME` GPU priority and core affinity, and enforces a 60-second anti-loop cooldown. A restart only helps when `dwm.exe` itself has leaked or wedged. If the stall comes back within minutes, the load is real, so the cooldown doubles after each such relapse (2, 4, 8 ... up to 32 minutes) instead of blinking the screen again and again.

## Install

### Option 1: One-line install (recommended)

Run in PowerShell. This downloads the latest release binary into `%ProgramFiles%\WinCompositorGuard`, verifies its SHA256 hash against the release's `SHA256SUMS.txt` (and its Authenticode signature when the release is signed), registers a zero-UAC interactive logon task, and starts the tray daemon right away (user configuration stays in `%LOCALAPPDATA%\WinCompositorGuard\config.ini`). The installer stops without installing anything if the checksum is missing or does not match:

```powershell
irm https://raw.githubusercontent.com/LoreanXavier/WinCompositorGuard/main/install.ps1 | iex
```

### Option 2: Manual download

1. Download `WinCompositorGuard.exe` from [Releases](https://github.com/LoreanXavier/WinCompositorGuard/releases/latest).
2. Double-click it (accept the UAC prompt once). A 2x2 core-grid icon appears in the system tray (check the `^` overflow tray on Windows 11); the bottom-right core shows live compositor state (green = healthy, amber = degraded, red = stalled, gray = paused).
3. Right-click the tray icon and check **Start with Windows** so it launches silently on every boot without prompting again.

### Updates

`WinCompositorGuard.exe` makes **zero background network requests** and has **no in-app binary downloader**. Clicking **Check for Updates** in the tray menu performs a single read-only version check against GitHub Releases and offers to open the Releases page in your browser. To update, re-run `install.ps1` (which verifies `SHA256SUMS.txt`), download a new release manually, or build from source. Every release binary also includes a GitHub build provenance attestation (`gh attestation verify WinCompositorGuard.exe --repo LoreanXavier/WinCompositorGuard`).

`--install` and `--uninstall` request a clean shutdown from a running tray or silent instance before making changes (and also support graceful `WM_CLOSE` handoff for running v1.0.0–v1.0.2 tray instances). Setup stops with exit code 2 if a legacy headless/silent instance has no compatible shutdown channel, 3 if it exits without completing the handoff, or 4 if setup cannot confirm shutdown. If a legacy headless instance cannot be stopped cleanly, disable the **WinCompositorGuard** task in Task Scheduler, reboot, then retry setup.

The one-shot commands `--install`, `--uninstall`, and `--heal-dwm` return the elevated command's exit code. In PowerShell, use `(Start-Process .\WinCompositorGuard.exe -ArgumentList --install -NoNewWindow -Wait -PassThru).ExitCode` to wait for the GUI executable and read its status.

### CLI flags

You can inspect live metrics or control the daemon from any terminal:

```powershell
WinCompositorGuard.exe --monitor      # Open live read-only console dashboard alongside the running daemon
WinCompositorGuard.exe --once         # Print one live diagnostic snapshot and exit
WinCompositorGuard.exe --dump-topology  # Print the CPU core/L3 layout and the lanes chosen from it (for bug reports)
WinCompositorGuard.exe --install      # Install to %ProgramFiles%\WinCompositorGuard, register logon task, start
WinCompositorGuard.exe --uninstall    # Stop daemon, remove the logon task and the installed files
WinCompositorGuard.exe --silent       # Run with no tray icon and no console window
WinCompositorGuard.exe --heal-dwm     # Trigger one clean dwm.exe restart (~300 ms) and exit
```

## Uninstall

*Since v1.1.6. In v1.1.5 and earlier, `--uninstall` stops the daemon and removes the logon task but leaves the executable in `%ProgramFiles%\WinCompositorGuard`; delete that folder by hand.*

```powershell
& "$env:ProgramFiles\WinCompositorGuard\WinCompositorGuard.exe" --uninstall
```

This stops the daemon (which restores everything it changed, see [Safety and limits](#safety-and-limits)), removes the logon task, and deletes `%ProgramFiles%\WinCompositorGuard`. Windows cannot delete a program while it runs, so the uninstaller moves its own executable to the temp folder and Windows deletes that copy at the next restart. `config.ini` is kept; add `--purge` to delete it too.

Nothing else stays behind. The guard writes no registry values unless you turned on `fix_mmcss_responsiveness`, and that one value (`SystemResponsiveness`) is not changed back by the uninstaller.

## Configuration

On first launch, `WinCompositorGuard.exe` creates `%LOCALAPPDATA%\WinCompositorGuard\config.ini` (open it from the tray via **Open Config**, and apply changes live without restarting via **Reload Config**):

```ini
isolate_interactive_core = 1
prefer_e_core = 0
dwm_core_mask = auto
auto_heal_dwm = 1
auto_heal_mode = countdown
auto_heal_countdown_seconds = 10
dwm_heal_seconds = 12
neutralize_runaway_prio15 = 1
runaway_include_realtime = 0
enforce_gpu_priorities = 1
protect_shell_and_hooks = 1
throttle_compilers = 1
auto_isolate_cpu_pct = 12
auto_isolate_private_mb = 512
runaway_thread_cpu_pct = 65
fix_mmcss_responsiveness = 0
excluded_processes =
auto_pause_processes =
compiler_processes = rustc.exe,cargo.exe,cargo-clippy.exe,build-script-main.exe,build-script-build.exe,rust-analyzer-proc-macro-srv.exe,cl.exe,link.exe,lld.exe,lld-link.exe,gcc.exe,g++.exe,clang.exe,clang++.exe,msbuild.exe,ninja.exe
low_gpu_processes = python.exe,pythonw.exe,ollama.exe,llama-server.exe,ffmpeg.exe,handbrakecli.exe
hook_protected_processes =
```

Add heavy all-core render/benchmark tools (for example `blender.exe,cinebench.exe`) to `auto_pause_processes` to pause core isolation automatically while they run and resume when they exit.

A value the guard cannot use (text where a number belongs, a threshold outside its range, a misspelled setting) is ignored and the previous value stays in effect. The ignored lines are listed under **Recent Actions** in the Live Monitor after startup and after **Reload Config**. Accepted ranges: `auto_isolate_cpu_pct` 1-6400, `auto_isolate_private_mb` 64-1048576, `runaway_thread_cpu_pct` 20-100, `dwm_heal_seconds` 3-600, `auto_heal_countdown_seconds` 3-60.

`fix_mmcss_responsiveness = 1` sets the MMCSS `SystemResponsiveness` registry value to `10` when it is `0`. It is off by default and is the only persistent system change the guard can make. v1.1.5 and earlier did this automatically. [Microsoft's MMCSS documentation](https://learn.microsoft.com/en-us/windows/win32/procthread/multimedia-class-scheduler-service) says values below 10 are treated as 20, so whether `0` behaves differently on your system is something to measure, not assume.

## Safety and limits

- **No DLL injection, no hooks, no kernel drivers.** Everything runs in user mode using standard documented Win32/NT APIs (`SetProcessAffinityMask`, `SetThreadPriority`, `SetPriorityClass`, `SetProcessInformation`) plus `gdi32.dll!D3DKMTSetProcessSchedulingPriorityClass`. It never reads or writes another process's memory.
- **Anti-cheat compatibility.** Protected anti-cheat processes (EasyAntiCheat, Vanguard, BattlEye, Ricochet) return `ERROR_ACCESS_DENIED` to `OpenProcess(PROCESS_SET_INFORMATION)`. `WinCompositorGuard` caches denied PIDs on the first failure and skips them for the rest of their lifetime.
- **Clean exit.** Pausing or exiting undoes what the guard still owns: affinity masks, WDDM GPU priority classes, demoted thread priorities, compiler throttling, and the power-throttling override on `dwm.exe`. Each change is recorded with the identity of its target, so a reused process or thread ID is never touched, and anything a separate tool has changed in the meantime is left as that tool set it. Workload isolation only removes CPUs from the process's existing mask.
- **Child processes.** Windows gives a new process its parent's affinity mask. A game started from a confined launcher therefore starts confined too; the guard takes ownership of that inherited mask when the child appears, so Pause, Exit and `auto_pause_processes` give those cores back as well. Shell and excluded processes that inherit a workload mask are released immediately.
- **Crash recovery.** While it runs, the daemon keeps a small journal of what it owns in `%ProgramFiles%\WinCompositorGuard\owned-state.journal`. If the process is killed (Task Manager, an antivirus quarantine) before it can restore, the next start, install or uninstall puts everything back from that journal. Until then the changes stay in place; a reboot also clears them.
- **Elevation stays inside the guard.** The tray runs elevated, but **Open Config** and the Releases link are opened through Explorer at your normal privilege level, so your editor and browser never start as administrator.
- **What it cannot fix.** If a game runs inside a protected anti-cheat wrapper that blocks affinity changes, its CPU threads cannot be pulled off the last core; `dwm.exe` still gets `REALTIME` GPU priority, runaway `Priority 15` background threads are still demoted, and non-protected background apps (capture, browsers, compilers, AI) are still isolated.
- **Gaming & CPU trade-off.** Games have not been benchmarked systematically. The expectation on 8+ core CPUs (and dual-CCD X3D chips, where 100% of V-Cache cores stay untouched) is a small cost in average FPS in exchange for steadier frame pacing, because DWM and background apps stop contending with game threads; measure it in the games you play. Reserving 1 physical core does remove 1 core from 100%-all-core workloads (Cinebench, Blender, shader compilation, or rare all-core games on 6-core chips); use **Pause** in the tray menu to restore the prior affinity, or set `prefer_e_core = 1` on Intel/AMD hybrid CPUs.

## Building from source

Requires Windows 10/11 x64 and either MinGW-w64 (`g++` with C++20) or Visual Studio 2022 Build Tools (`cl.exe` / CMake).

```powershell
git clone https://github.com/LoreanXavier/WinCompositorGuard.git
cd WinCompositorGuard
.\build.ps1 -Strip
```

Or with CMake:

```powershell
cmake -B build -A x64
cmake --build build --config Release
```

The output is a single standalone binary at `build\WinCompositorGuard.exe`.

The CMake build also produces the regression tests. They use disposable child processes and never touch `dwm.exe` or other running programs:

```powershell
ctest --test-dir build -C Release --output-on-failure
```

## Code Signing Policy

Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).

**Status:** releases up to and including v1.1.7 are not code-signed, so Windows SmartScreen and some antivirus products warn about them or quarantine them. Signed binaries start with the first release published after the production certificate is issued. Until then, verify a download with `SHA256SUMS.txt` and the build provenance attestation described under [Updates](#updates), or build from source.

- **Scope:** Only release binaries built directly from this repository's source code via GitHub Actions (`.github/workflows/release.yml`) are signed. No local builds and no third-party binaries are signed.
- **Roles:** Committers, Reviewers, and SignPath Approvers: [@LoreanXavier](https://github.com/LoreanXavier).
- **Privacy:** This program does not collect telemetry or transfer any information to other networked systems unless specifically requested by the user (for example, clicking **Check for Updates** in the tray menu performs a single read-only version lookup against the GitHub Releases API).

## License

MIT. See [LICENSE](LICENSE).

## AI Disclosure

AI coding tools were used in profiling the compositor bottleneck, writing the C++20 implementation, and drafting this documentation. My focus has been on diagnosing the stutter on real hardware, verifying every measurement before and after each change, testing the daemon under live gaming and multitasking load, and deciding the design trade-offs.

## Support

WinCompositorGuard is built in spare time by one person. If it helped you and you want to support ongoing work on this and other tools, supporting it on Patreon is the way to help:

<a href="https://www.patreon.com/loreanxavier"><img src="https://img.shields.io/badge/Support%20on%20Patreon-F96854?style=for-the-badge&logo=patreon&logoColor=white" alt="Support on Patreon"></a>
