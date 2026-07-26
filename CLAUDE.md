# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

TinyWall — a Windows firewall front-end built on WFP (Windows Filtering Platform). C# / .NET Framework 4.8, WinForms, `LangVersion 9.0`, nullable enabled, no kernel driver. Root namespace `pylorak.TinyWall`. Upstream is in maintenance mode: keep changes small and in line with existing style.

This checkout is a **fork** — `origin` is `github.com/vangel76/TinyWall`, `upstream` is `github.com/pylorak/tinywall`. As of 2026-07-26, `master` carried no code changes of its own: it matched `upstream/master` exactly at `1df71b1` (upstream tag `rel-3.4.1`), so every commit in the log — dark mode, Ukrainian localization, DarkModeCS fixes — is upstream's work, not local. Only this file has been added on top. Run `git rev-list --left-right --count master...upstream/master` before assuming the fork has diverged further. Code stays in the `pylorak.*` namespaces — don't rename them.

### Fork-local changes: branch `security-hardening`

Four commits from a security review (2026-07-26), in dependency-free order:

| Commit | Scope |
|---|---|
| `bfdf6e6` | WFP net-event: per-thread `StringBuilder` (callbacks are not serialized), catch-all in the native handlers, length-aware `appId` blob read, RFC 5952 IPv6 formatting |
| `b3f829f` | Verify the downloaded MSI (hash + Authenticode + publisher pin) before executing; HTTPS/host allowlist on descriptor URLs |
| `619e921` | Password salt from `RandomNumberGenerator`, not `System.Random` |
| `481e96f` | **Fork-only.** Disables the online update mechanism entirely |

The first three are upstream-suitable. **`481e96f` must be excluded from anything sent upstream** — it turns off a feature the upstream project needs.

The IPv6 fix matters beyond cosmetics: `TinyWallServer.AutoLearnLogEntry()` compares `entry.RemoteIp` against the literal `"::1"` to skip machine-local traffic, and the old formatter emitted `0:0:0:0:0:0:0:0001`, so that check never fired.

`UpdateChecker.UpdatesEnabled` is the master switch for updates. Every network path — the service's two-day timer, the controller balloon, `Updater.StartUpdate()`, and `UpdateChecker.GetDescriptor()` itself — is gated behind it, deliberately *independent* of the `AutoUpdateCheck` config flag so an existing config with the flag set still produces no update traffic. Flipping it back to `true` requires repointing `UPDATE_HOST` and the publisher pin in `Updater.InstallUpdate()` at infrastructure this fork controls.

## Build

```powershell
$msb = "C:\Program Files\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin\MSBuild.exe"

# Restore + build the app (this is all CI does)
dotnet restore TinyWall\TinyWall.csproj
& $msb TinyWall\TinyWall.csproj /p:Configuration=Release /p:RestorePackages=false

# Installer (needs WiX v3.14; stage the binaries first — see below)
& $msb MsiSetup\MsiSetup.wixproj /p:Configuration=Release /p:Platform=x86 `
    "/p:WixTargetsPath=${env:ProgramFiles(x86)}\MSBuild\Microsoft\WiX\v3.x\wix.targets"
```

**Use .NET Framework MSBuild, not `dotnet build`.** The two `COMReference` items make `dotnet build` fail with `MSB4803: ResolveComReference is not supported on the .NET Core version of MSBuild`. `ResolveComReference` does the type-library import in-process, so no separate Windows SDK / `TlbImp.exe` is required — but the VS install does need the **".NET desktop development"** workload, or MSBuild cannot resolve `Microsoft.NET.Sdk`.

`WixTargetsPath` must be passed explicitly unless the WiX Visual Studio extension is installed; the project otherwise looks for the targets under the VS directory, where only that extension puts them. WiX 3.14 installs them to `%ProgramFiles(x86)%\MSBuild\Microsoft\WiX\v3.x\`.

The MSI is emitted as **`MsiSetup/bin/Release/TinyWall_x86.msi`**. Note `.github/workflows/build.yml` uploads `TinyWallInstaller.msi`, which is not the name WiX produces — that CI step is broken upstream.

The individual `pylorak.*` projects *can* be built standalone with `dotnet build` (no COM references), which is a fast way to syntax-check library changes without the full app build.

`TinyWall.csproj` is the only project that needs building. The `pylorak.*` and `Microsoft.Samples` projects exist for IDE organization only — `TinyWall.csproj` `<Compile Include="../pylorak.*/*.cs" LinkBase="..." />` pulls their sources in directly, so a change to any `pylorak.*` file is picked up by building `TinyWall.csproj`. Do not add a ProjectReference to them.

Before building the MSI, copy `TinyWall/bin/Release/{TinyWall.exe,TinyWall.exe.config,*.dll}` plus per-language `<lang>/TinyWall.resources.dll` satellites into `MsiSetup/Sources/ProgramFiles/TinyWall/` (that folder is gitignored). See `.github/workflows/build.yml` for the exact staging script.

There is **no test project and no test framework** in this repo. Verification is manual, via the run modes below.

Two COM references (`NetFwTypeLib`, `TaskScheduler`) are resolved from the live system type libraries at build time, not from NuGet.

## Running / debugging

A single `TinyWall.exe` is service, GUI, installer and dev tool; `Program.Main` dispatches on command-line flags (`CmdLineArgs.cs`):

| Flag | Mode |
|---|---|
| *(none)* | `Controller` — tray GUI (`TinyWallController`, an `ApplicationContext`, not a Form) |
| `/service` | `Service` — the WFP engine host; also chosen when `!Environment.UserInteractive` |
| `/selfhosted` | service + controller in one process — **the practical way to debug**; must run elevated |
| `/develtool` | `DevelToolForm` — profile/database/update creators, ResX optimizer, batch signer |
| `/install`, `/uninstall` | service install/removal via `TinyWallDoctor` |
| `/autowhitelist`, `/updatenow`, `/startup` | controller behavior modifiers |

`#if DEBUG` changes real behavior throughout, not just logging:
- `Utils.AppDataPath` / `ServerConfiguration.AppDataPath` point at the **binary's own folder** in Debug, and `%ProgramData%\TinyWall` in Release. So a Debug build reads `profiles.json`, `config`, logs from `TinyWall/bin/Debug`.
- Debug runs the service in-process instead of under the SCM, requires an elevated process, skips `TinyWallDoctor.EnsureHealth`, skips installing downloaded updates, and tears down all WFP objects on exit (Release deliberately leaves them, since filters are `PERSISTENT`/`BOOTTIME`).

## Architecture

Two halves talking over a named pipe (`"TinyWallController"`), never sharing memory:

```
TinyWallController (GUI, user)  ──Controller.cs──> PipeClientEndpoint
                                                        │ JSON TwMessage
                                                        ▼
                              PipeServerEndpoint ──> BlockingCollection<TwRequest> Q
                                                        │
                            TinyWallServer.Run() single worker thread → ProcessCmd()
                                                        │
                                                   pylorak.Windows.WFP Engine
```

**Single-threaded server.** Every mutation goes through `Q` and is executed by the one thread in `TinyWallServer.Run()`. Pipe handlers, the minute timer, the WMI process-start watcher, NIC/registry/power watchers all *enqueue* `TwRequest`s and block on `req.Response`; none of them touch WFP directly. Preserve this — WFP filter installation is only legal from that thread.

**Message protocol** (`MessageType.cs`, `Message.cs`). The numeric value of `MessageType` *is* the authorization model, enforced in `PipeServerDataReceived`:
- `< 32` — general responses
- `> 31` read commands
- `> 1023` unprivileged writes (`UNLOCK`)
- `> 2047` privileged writes — rejected with `RESPONSE_LOCKED` when password-locked
- `> 4095` service-internal only — rejected outright if they arrive from a client

Adding a message means: enum entry in the right numeric band, a `TwMessage` record, registration in **both** `TwMessageConverter` switches (`Message.cs`) **and** `SourceGenerationContext` (`SerializationHelper.cs`), plus a `ProcessCmd` case.

**Serialization.** `System.Text.Json` with source generation (`SourceGenerationContext`); every serializable type implements `ISerializable<T>` returning its `JsonTypeInfo`. Polymorphic hierarchies (`TwMessage`, `ExceptionSubject`, `ExceptionPolicy`) use hand-written `PolymorphicJsonConverter<T>` subclasses keyed on an integer discriminator property (`Type` / `SubjectType` / `PolicyType`) — a new subclass must be added to that converter's switch *and* the source-gen context, or it fails at runtime, not compile time. The `DataContract`/`DataMember` attributes and `SerializationHelper.LoadFromXMLFile` are legacy, kept solely to import pre-3.0 XML configs; `DeserializeFromFile` silently falls back to XML and rewrites as JSON.

**Config → rules → filters pipeline.** The key chain to understand:

`ServerConfiguration` (encrypted JSON at `<AppData>/config`, AES key derived in `ServerConfiguration.Save/Load`) holds profiles; each profile holds `FirewallExceptionV3` entries. An exception = `ExceptionSubject` (Global / Executable / Service / AppContainer) + `ExceptionPolicy` (HardBlock / Unrestricted / TcpUdpOnly / RuleList). `TinyWallServer.GetRulesForException` expands policies into `RuleDef`s; `AssembleActiveRules` adds mode-dependent defaults; `ConstructFilter` translates each `RuleDef` into WFP filters, fanning out over the 14 `LayerKeyEnum` layers (v4/v6 × ALE connect/recv-accept/listen/resource-assignment + ICMP error + transport discard).

Filter precedence is the `FilterWeights` enum, not filter order: `Blocklist(9M) > RawSocketPermit > RawSocketBlock > UserBlock > UserPermit > DefaultPermit > DefaultBlock(3M)`.

Every filter is registered **twice** (`InstallWfpFilter`) — once `PERSISTENT`, once `BOOTTIME` — which is how TinyWall protects the machine before its service starts. Consequence: filters survive process death, so `DeleteWfpObjects` on the `TINYWALL_PROVIDER_KEY` provider is what cleans up, and it must run inside a WFP transaction or it is extremely slow.

**Application database.** `TinyWall/Database/**/*.json` (one file per app; `SpecialApplications/` = the "Special ..." entries shown in the UI) are *sources*. The dev tool's `Database creator` tab merges them into a single `profiles.json`, which is the file the app actually loads (`AppDatabase.DBPath`). For Debug builds drop the result in `TinyWall/bin/Debug`. `SubjectIdentity.SearchPaths` entries are resolved by `Parser/RecursiveParser` supporting `{folder:pf|pf64|pf32|sys32|twpath|LocalAppData|windows}`, `{reg:...}`, `{parent:...}`, `{NoTrailingSlash:...}` plus environment variables.

**Change tracking.** Client and server each hold a `Guid` changeset (`GlobalInstances.ServerChangeset` / `ClientChangeset`). `GET_SETTINGS` sends the client's guid; the server returns full config only when they differ. Any code path that mutates server state must assign a fresh `Guid.NewGuid()` to `ServerChangeset` or the GUI will not refresh. `PUT_SETTINGS` refuses the write (returns `warning=true`) if the client's changeset is stale.

**Child-process rule inheritance** (`ChildInheritance` / `ChildInheritedSubjectExes` under `InheritanceGuard`): exceptions flagged `ChildProcessesInherit` cause a WMI `Win32_ProcessStartTrace` watcher to walk each new process's parent chain and inject temporary rules via `ADD_TEMPORARY_EXCEPTION`. These temporaries are cleared by the periodic full reload (every 30 min in the `MINUTE_TIMER` handler).

**Paths.** WFP wants NT-native paths; the UI wants Win32 paths. `pylorak.Windows.PathMapper` converts both ways and caches; mount-point registry changes and volume device events trigger a rebuild + rule reload (debounced through `EventMerger`).

**Supporting libraries** (compiled into the exe):
- `pylorak.Windows.WFP` — P/Invoke wrapper over fwpuclnt: `Engine`, `Filter`, `FilterCondition`, `Transaction`, `Sublayer`, net-event subscription.
- `pylorak.Windows.Services` — custom `ServiceBase` (not `System.ServiceProcess`), giving power/device/session notifications the BCL one does not expose.
- `pylorak.Windows` — process/path/network/netstat/registry helpers, `WinTrust` signature checks.
- `pylorak.Utilities` — `AtomicFileUpdater`, `FileLocker`, `CircularBuffer`, `EventMerger`, `ThreadThrottler`, `Pbkdf2`, span helpers.

## Conventions

- **Localization**: every user-visible string lives in `Resources/Messages.resx` (or `Exceptions.resx`), and each form has ~17 `Form.<lang>.resx` satellites. When adding a control or string, add the neutral resource only — translations arrive via the `LocalizationPack`. New `.resx` files must be registered in `TinyWall.csproj` with the right `DependentUpon` (note `MainForm.*.resx` depends on `TinyWallController.cs`).
- `Utils.Log` / `Utils.LogException` with `LOG_ID_SERVICE` / `LOG_ID_GUI` / `LOG_ID_INSTALLER`; logs go under `<AppData>/logs`.
- Swallowed exceptions around WFP/WMI/registry calls are deliberate — the service must not die on one bad rule. Match the surrounding pattern rather than adding rethrows.
- `HierarchicalStopwatch` blocks are perf instrumentation, enabled by an `enable-timings` marker file in `<AppData>`; keep the `using var timer = new HierarchicalStopwatch("...")` idiom when adding comparable code paths.
- `.editorconfig` disables IDE1006 naming rules; the codebase mixes PascalCase fields with properties intentionally.
- Version lives in `TinyWall/TinyWall.csproj` `<Version>`; user-facing changes get an entry in `Changelog.txt`.
