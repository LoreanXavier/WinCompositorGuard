<div align="center">

# WinCompositorGuard

**A standalone Windows 10/11 daemon that stops mouse stutter, sluggish typing, and slow Alt-Tab under heavy CPU and GPU load.**

<a href="https://www.patreon.com/loreanxavier"><img src="https://img.shields.io/badge/Support%20on%20Patreon-F96854?style=for-the-badge&logo=patreon&logoColor=white" alt="Support on Patreon"></a>

![Platform](https://img.shields.io/badge/platform-Windows%2010%20%2F%2011%20x64-0078D6?style=for-the-badge&logo=windows&logoColor=white)
![Language](https://img.shields.io/badge/C%2B%2B20-Win32%20%2F%20NT%20%2F%20WDDM-2b2b2b?style=for-the-badge&logo=cplusplus&logoColor=white)
![Dependencies](https://img.shields.io/badge/dependencies-0-2ea043?style=for-the-badge)
![License](https://img.shields.io/badge/license-MIT-2b2b2b?style=for-the-badge)

**[Why Windows stalls](#why-windows-stalls-under-load) · [Measured results](#measured-results) · [How it works](#how-it-works) · [Install](#install) · [Configuration](#configuration) · [Safety and limits](#safety-and-limits) · [Building](#building-from-source) · [AI Disclosure](#ai-disclosure) · [Support](#support)**

</div>

> [!IMPORTANT]
> **WinCompositorGuard is made by one person in their spare time.** If it fixed your stutter and you want to support further work on it, please consider supporting on [**Patreon**](https://www.patreon.com/loreanxavier).

<p align="center">
  <img src="docs/benchmark.svg" alt="Measured DwmFlush refresh rate, frame spikes, and dwm.exe CPU saturation before and after running WinCompositorGuard" width="880">
</p>

## What it does

Under mixed load (a DX12 game, screen capture or streaming, a background build, CUDA/AI inference, or a sensor monitor), Windows can drop desktop composition, cursor motion, typing animations, and Alt-Tab down to 2-15 FPS even when the GPU still has headroom. Registry tweaks and Windows Settings do not fix it because the bottleneck sits in runtime thread scheduling, WDDM GPU queue priority, and Desktop Window Manager (`dwm.exe`) saturation.

`WinCompositorGuard.exe` is a single native C++20 binary (~1.2 MB, static build, zero external DLLs, no Windhawk, no kernel driver, no DLL injection). It runs in the system tray or headless in the background, keeps a dedicated physical performance core clear for `dwm.exe` and input handling, raises `dwm.exe` to WDDM `REALTIME` GPU scheduling, demotes runaway `Priority >= 15` threads that spin on a core, protects shell and global input hook processes from being pushed to `Idle`, and can reset a leaked `dwm.exe` cleanly if it collapses.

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
4. **Priority inversion on global input hooks and shell hosts.** Any app using `SetWindowsHookExW(WH_KEYBOARD_LL)` or `WH_MOUSE_LL` (push-to-talk clients, hotkey managers, mouse tools) receives every keystroke and mouse packet synchronously from `win32kbase.sys` on a `Priority 8` thread. When `Priority 15/16/26` threads saturate all cores (made worse by `SystemResponsiveness = 0` in MMCSS and third-party RAM optimizers demoting `sihost.exe` to `Idle (4)`), the hook thread misses its wake-up window and input stalls up to `LowLevelHooksTimeout` (`300 ms`, ~3.3 FPS).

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

## How it works

<p align="center">
  <img src="docs/architecture.svg" alt="WinCompositorGuard runtime CPU core lane partitioning and WDDM GPU priority architecture" width="880">
</p>

1. **Topology-aware physical core isolation.** On startup, `GetLogicalProcessorInformationEx(RelationProcessorCore)` and `RelationCache` (L3) map physical cores, `EfficiencyClass` tiers, and CCD cache domains:
   - **Dual-CCD Ryzen X3D (7900X3D / 7950X3D / 9900X3D / 9950X3D):** detects asymmetric L3 cache domains (32 MB vs 96 MB) and pins `dwm.exe` to the last physical core of the **non-X3D frequency CCD**, keeping 100% of 3D V-Cache cores untouched for games while giving DWM higher boost clocks.
   - **Symmetric multi-CCD Ryzen (5950X / 7950X / 9950X):** pins `dwm.exe` to the last core of CCD1 so the primary CPPC-preferred CCD0 stays uncontested.
   - **Single-CCD Ryzen (e.g. 7800X3D / 9800X3D):** selects the last physical core (`Core 7`, mask `0xC000`, CPUs 14-15 on an 8-core chip).
   - **Intel / AMD hybrid CPUs (12th Gen+ / Core Ultra / Ryzen AI):** selects the last P-core by default so 240 Hz+ composition stays off shared E-core clusters; set `prefer_e_core = 1` in `config.ini` to reserve a compute E-core instead (skipping low-power SoC LP-E cores on 3-tier Core Ultra chips).
   - Automatically disables core isolation on `< 4` physical cores or `> 64`-thread multi-group workstations (Threadripper/EPYC) so multi-group apps are never confined to Group 0.
2. **Dynamic workload classification.** Rather than relying on a hardcoded game list, a 1 Hz `NtQuerySystemInformation(5)` delta pass detects any non-OS process using `>= 12%` of a core or `>= 512 MB` private memory and confines it to `Cores 0..N-2` via `SetProcessAffinityMask`. Heavy games, browsers, capture tools, and AI runtimes stay off the compositor core automatically.
3. **WDDM kernel GPU priority enforcement.** Using `SeDebugPrivilege` and `gdi32.dll!D3DKMTSetProcessSchedulingPriorityClass`, the daemon sets `dwm.exe` to `D3DKMT_SCHEDULINGPRIORITYCLASS_REALTIME (5)` and caps unfocused background compute/transcode apps configured in `low_gpu_processes` (default: Python, Ollama, llama-server, FFmpeg, HandBrakeCLI) to `BELOW_NORMAL (1)`, automatically restoring them to `NORMAL (2)` when focused.
4. **Surgical runaway thread neutralizer.** Any non-OS thread (excluding `System`, `dwm.exe`, `csrss.exe`, `audiodg.exe`) sustaining `>= 65%` of a core at `Priority >= 15` for 2 consecutive ticks has only that thread lowered to `THREAD_PRIORITY_BELOW_NORMAL`. The parent application keeps running without locking a core.
5. **Shell and input-hook anti-demotion + compiler governor.** Prevents core Windows shell/input processes (`sihost.exe`, `explorer.exe`, `TextInputHost.exe`, `ShellExperienceHost.exe`, `ctfmon.exe`) plus any user apps listed in `hook_protected_processes` from dropping below `NORMAL_PRIORITY_CLASS`, and sets background compiler workers (`compiler_processes` in `config.ini`) to `IDLE_PRIORITY_CLASS` with `PROCESS_POWER_THROTTLING_EXECUTION_SPEED` (EcoQoS).
6. **Multi-monitor DWM collapse auto-heal.** A low-overhead background probe scans all active displays via `EnumDisplayDevicesW`, enumerates all DXGI adapters/outputs for VBlank and MPO telemetry (targeting the highest-refresh-rate display and auto-recovering after display hotplug/TDR), and reads the live DWM composition clock via `DwmGetCompositionTimingInfo`. On mixed refresh-rate setups (e.g. 60 Hz primary + 240 Hz secondary), stall detection compares `DwmFlush()` against the true DWM clock target so there are zero false alarms. If consecutive probes show the same DWM thread in the guard's Windows session at or above `88%` while composition stays below `35%` of its target clock for 12 seconds by default, the daemon verifies the process and thread identities and restarts the local compositor (Windows respawns a fresh compositor in ~300 ms without closing open apps) and reapplies `REALTIME` GPU priority and core affinity immediately.

## Install

### Option 1: One-line install (recommended)

Run in PowerShell from the administrator account you use to sign in. Setup verifies the release SHA256 before requesting elevation. It installs the executable in `%ProgramFiles%\WinCompositorGuard`, registers **WinCompositorGuard Protected** for that account's interactive logon, fixes `SystemResponsiveness` if it is set to `0`, and requests an immediate tray launch.

```powershell
irm https://raw.githubusercontent.com/LoreanXavier/WinCompositorGuard/main/install.ps1 | iex
```

### Option 2: Manual download

1. Download and verify `WinCompositorGuard.exe` from a protected release newer than v1.1.0 on [GitHub](https://github.com/LoreanXavier/WinCompositorGuard/releases/latest).
2. Double-click it (accept the UAC prompt once). A 2x2 core-grid icon appears in the system tray (check the `^` overflow tray on Windows 11); the bottom-right core shows live compositor state (green = healthy, amber = degraded, red = stalled, gray = paused).
3. Right-click the tray icon and check **Start with Windows** to install the protected copy and launch it automatically at logon.

### Updates

**Check for Updates** checks GitHub Releases on demand. **Yes** downloads the matching release and checksum over HTTPS, verifies SHA256, then requests UAC approval for protected setup. **No** opens GitHub Releases in your normal-user browser. The checker uses a separate copy in your temporary directory so the daemon can exit during setup. It removes the downloaded installer when setup finishes and replaces the checker copy on the next check.

The one-line installer and direct tray install require a protected release with a stable numeric tag newer than **v1.1.0**, `WinCompositorGuard.exe`, and `SHA256SUMS.txt`. Until that release is published, build this source with MSVC. Before tagging the first protected release, update both app version constants in `src/main.cpp` to match the release tag.

Use the protected installer or a trusted MSVC build to migrate from **v1.1.0 or earlier**. Setup disables both task names and removes the legacy registration before requesting shutdown. This prevents a queued v1.1.0 launch from starting after the handoff. Setup uses the cooperative shutdown channel for v1.1.0 tray and silent instances.

**If v1.0.2 or earlier is running, plan for a reboot.** Setup asks a matching legacy tray to exit. Even on normal exit those releases leave their mutex abandoned, so setup returns code 3. A silent instance or a tray that setup cannot identify returns code 2. In either case, disable **WinCompositorGuard** in Task Scheduler if it is still registered, reboot, then rerun setup.

Setup retires any previous protected registration before staging the new executable. Use the same handoff with `--uninstall` to retire either registration.

The protected task runs the Program Files executable with that directory as its working directory. Administrators and SYSTEM control the installed files and task. Per-user configuration stays in `%LOCALAPPDATA%\WinCompositorGuard`. Setup leaves legacy files there for the account owner to remove after migration. Diagnostic logs stay in memory.

| Exit code | Recovery |
| --- | --- |
| 2 | The active instance has no compatible shutdown channel. Disable the legacy task and reboot. |
| 3 | The handoff ended without a clean exit. Reboot before retrying. |
| 4 | Setup could not get maintenance access or confirm shutdown. Close tray menus or dialogs, wait for other maintenance to finish, then retry. |
| 5 | Verify the installer source and have an administrator inspect the Program Files install path for unexpected permissions or redirects. |
| 6, 9 | Check the task registrations and retry from a verified protected release or trusted MSVC build. |
| 7 | Task Scheduler registered the task but did not accept the launch request. Run **WinCompositorGuard Protected** from Task Scheduler. |
| 10 | Setup could not remove a failed registration. Inspect **WinCompositorGuard Protected** in Task Scheduler before retrying. |

If an upgrade fails after disabling a task, leave it disabled while you recover.

The one-shot commands `--install`, `--uninstall`, and `--heal-dwm` return the elevated command's exit code. In PowerShell, use `(Start-Process .\WinCompositorGuard.exe -ArgumentList --install -NoNewWindow -Wait -PassThru).ExitCode` to wait for the GUI executable and read its status.

### CLI flags

You can inspect live metrics or control the daemon from any terminal:

```powershell
WinCompositorGuard.exe --monitor      # Open live read-only console dashboard alongside the running daemon
WinCompositorGuard.exe --once         # Print one live diagnostic snapshot and exit
WinCompositorGuard.exe --install      # Install to Program Files, register logon task, fix MMCSS, start
WinCompositorGuard.exe --uninstall    # Stop daemon and remove its logon tasks
WinCompositorGuard.exe --silent       # Run with no tray icon and no console window
WinCompositorGuard.exe --heal-dwm     # Trigger one clean dwm.exe restart (~300 ms) and exit
```

## Configuration

On first launch, `WinCompositorGuard.exe` creates `%LOCALAPPDATA%\WinCompositorGuard\config.ini` (open it from the tray via **Open Config**, and apply changes live without restarting via **Reload Config**):

```ini
isolate_interactive_core = 1
prefer_e_core = 0
dwm_core_mask = auto
auto_heal_dwm = 1
dwm_heal_seconds = 12
neutralize_runaway_prio15 = 1
enforce_gpu_priorities = 1
protect_shell_and_hooks = 1
throttle_compilers = 1
auto_isolate_cpu_pct = 12
auto_isolate_private_mb = 512
runaway_thread_cpu_pct = 65
excluded_processes =
auto_pause_processes =
compiler_processes = rustc.exe,cargo.exe,cl.exe,link.exe,lld.exe,lld-link.exe,gcc.exe,g++.exe,clang.exe,clang++.exe,msbuild.exe,ninja.exe
low_gpu_processes = python.exe,pythonw.exe,ollama.exe,llama-server.exe,ffmpeg.exe,handbrakecli.exe
hook_protected_processes =
```

Add heavy all-core render/benchmark tools (for example `blender.exe,cinebench.exe`) to `auto_pause_processes` to pause core isolation automatically while they run and resume when they exit.

## Safety and limits

- **No DLL injection, no hooks, no kernel drivers.** Everything runs in user mode using standard documented Win32/NT APIs (`SetProcessAffinityMask`, `SetThreadPriority`, `SetPriorityClass`, `SetProcessInformation`) plus `gdi32.dll!D3DKMTSetProcessSchedulingPriorityClass`. It never reads or writes another process's memory.
- **Anti-cheat compatibility.** Protected anti-cheat processes (EasyAntiCheat, Vanguard, BattlEye, Ricochet) return `ERROR_ACCESS_DENIED` to `OpenProcess(PROCESS_SET_INFORMATION)`. `WinCompositorGuard` caches denied PIDs on the first failure and skips them for the rest of their lifetime.
- **Clean exit.** Pausing or exiting restores the original affinity of each live process whose mask the guard changed and still owns. Workload isolation only removes CPUs from the process's existing mask. If a separate tool changes the mask, the guard leaves that mask in place on Pause or Exit.
- **What it cannot fix.** If a game runs inside a protected anti-cheat wrapper that blocks affinity changes, its CPU threads cannot be pulled off the last core; `dwm.exe` still gets `REALTIME` GPU priority, runaway `Priority 15` background threads are still demoted, and non-protected background apps (capture, browsers, compilers, AI) are still isolated.
- **Gaming & CPU trade-off.** In games on 8+ core CPUs (and dual-CCD X3D chips, where 100% of V-Cache cores stay untouched), average FPS impact is typically ~0-3% while 1% lows and frame pacing often improve because DWM and background apps stop contending with game threads. Reserving 1 physical core does remove 1 core from 100%-all-core workloads (Cinebench, Blender, shader compilation, or rare all-core games on 6-core chips); use **Pause** in the tray menu to restore the prior affinity, or set `prefer_e_core = 1` on Intel/AMD hybrid CPUs.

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

## License

MIT. See [LICENSE](LICENSE).

## AI Disclosure

AI coding tools were used in profiling the compositor bottleneck, writing the C++20 implementation, and drafting this documentation. My focus has been on diagnosing the stutter on real hardware, verifying every measurement before and after each change, testing the daemon under live gaming and multitasking load, and deciding the design trade-offs.

## Support

WinCompositorGuard is built in spare time by one person. If it helped you and you want to support ongoing work on this and other tools, supporting it on Patreon is the way to help:

<a href="https://www.patreon.com/loreanxavier"><img src="https://img.shields.io/badge/Support%20on%20Patreon-F96854?style=for-the-badge&logo=patreon&logoColor=white" alt="Support on Patreon"></a>
