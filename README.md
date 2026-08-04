<br />
<div align="center">
  <h3 align="center">TinyWall</h3>

  <p align="center">
    A free, lightweight and non-intrusive firewall
    <br />
    <a href="https://tinywall.pados.hu"><strong>Website »</strong></a> | <a href="https://tinywall.pados.hu/download.php"><strong>Download »</strong></a>
  </p>
</div>

## About

TinyWall is a free, lightweight, and non-intrusive, secure by default firewall for Windows. Built to just simply sit in your system tray, quietly blocking any application you did not explicitly allow network access. TinyWall installs no kernel drivers, so it cannot negatively influence system stability. It also repects your privacy and collects absolutely no data about the user or their computer.

This repository houses the source code of TinyWall as found at its [official website](https://tinywall.pados.hu).

## About this fork

This is a personal fork of [pylorak/tinywall](https://github.com/pylorak/tinywall), maintained for private use. It is **not** affiliated with or endorsed by Károly Pados, and the binaries built from it are **not** the ones distributed at tinywall.pados.hu.

The fork exists to carry a small set of changes from a security review of 3.5.1 (`1df71b1`, upstream tag `rel-3.4.1`). They live on the [`security-hardening`](../../tree/security-hardening) branch:

- **WFP net-event handling** — the per-subscription `StringBuilder` was shared across callbacks that WFP does not guarantee to serialize; the native callback handlers had no exception containment, so a fault could terminate the SYSTEM service; and the app-ID blob was read with `PtrToStringAuto()`, ignoring the blob length and scanning past the buffer for a terminator.
- **IPv6 formatting** — addresses were rendered non-canonically (`::1` became `0:0:0:0:0:0:0:0001`), which silently defeated the `"::1"` loopback comparison in auto-learn mode. Now RFC 5952 canonical form.
- **Update path** — the downloaded installer was executed with no hash and no signature check. It is now verified by hash (when the descriptor supplies one), by Authenticode, and against the publisher of the running executable; descriptor download URLs are constrained to HTTPS on the update host.
- **Password salt** — generated with `RandomNumberGenerator` instead of a clock-seeded `System.Random`.
- **Online updates are disabled entirely** in this fork (`UpdateChecker.UpdatesEnabled`). These binaries are not signed by the upstream publisher, so pulling updates from tinywall.pados.hu would replace this build with the upstream one. Update by rebuilding from source.
- **Fail-closed WFP updates** — filter construction/registration errors now abort the atomic transaction, mandatory default-deny rules are checked, installed persistent filter identities are monitored, and Microsoft Firewall compatibility rules are activated only after WFP succeeds.
- **Validated, protected configuration** — modes and collection sizes are validated before use; settings apply with rollback; machine configuration uses DPAPI instead of fixed-key AES-CBC.
- **Local control-channel hardening** — named-pipe peers authenticate both directions, remote/non-interactive callers are denied, commands use an explicit allowlist, messages are size-limited, and password unlock state is scoped to one process/session with rate limiting.
- **Machine-data and application identity hardening** — ProgramData ACLs are repaired at service start, reparse points are rejected, and executable exceptions pin a valid publisher key or SHA-256 file identity.
- **Security regression tests and release checks** — CI audits NuGet packages, runs security tests, pins WiX, emits a dependency manifest, fixes MSI artifact naming, and optionally signs EXE/MSI artifacts.

The first four are upstream-suitable and are being offered upstream. The update-disable commit is fork-only.

Local builds remain unsigned unless you sign them. CI signs Release EXE/MSI artifacts when repository secrets `SIGNING_CERT_BASE64` and `SIGNING_CERT_PASSWORD` contain a code-signing PFX and its password. If you fork this in turn and distribute binaries, please follow the upstream request below and pick a name dissimilar to "TinyWall".

See [CLAUDE.md](CLAUDE.md) for build and architecture notes.

## How to build

### Necessary tools

- Microsoft Visual Studio 2026 (or 2022)
- [Wix v3.14 Toolset](https://github.com/wixtoolset/wix3/releases/tag/wix3141rtm)
- [Visual Studio extension for Wix v3 Toolset](https://marketplace.visualstudio.com/items?itemName=WixToolset.WixToolsetVisualStudio2022Extension)

### To build the application

1. Open the solution file in Visual Studio and compile the `TinyWall` project. The other projects referenced inside the solution need not be built separately as they will be statically compiled into the application.
1. Done.

Run security regression tests with:

```powershell
dotnet restore SecurityTests\TinyWall.SecurityTests.csproj
& $msbuild SecurityTests\TinyWall.SecurityTests.csproj /p:Configuration=Release /p:RestorePackages=false
& SecurityTests\bin\Release\TinyWall.SecurityTests.exe
```

### To update/build build the database of known applications

1. Adjust the individual JSON files in the `TinyWall\Database` folder.
1. Start the application with the `/develtool` flag.
1. Use the `Database creator` tab to create one combined database file in JSON format. The output file will be called `profiles.json`.
1. To use the new database in debug builds, copy the output file to the `TinyWall\bin\Debug` folder.
1. Done.

### To build the installer

1. Copy the compiled application files and all dependencies into the `MsiSetup\Sources\ProgramFiles\TinyWall` folder.
1. Update the files as necessary inside the `MsiSetup\Sources\CommonAppData\TinyWall` folder. See instructions above about creating the database.
1. Open the solution file in Visual Studio and compile the `MsiSetup` project.
1. Done.

To build the installer from the command line instead, `WixTargetsPath` has to be passed explicitly unless the WiX Visual Studio extension is installed, because the project otherwise looks for the targets under the Visual Studio directory:

```powershell
& $msbuild MsiSetup\MsiSetup.wixproj /p:Configuration=Release /p:Platform=x86 `
    "/p:WixTargetsPath=${env:ProgramFiles(x86)}\MSBuild\Microsoft\WiX\v3.x\wix.targets"
```

Note the output is `MsiSetup\bin\Release\TinyWall_x86.msi`. Use the .NET Framework MSBuild, not `dotnet build` — the COM references make the latter fail with `MSB4803`.

## Contributing

Feel free to open issues, feature- or pull-requests. I kindly ask for patience though, as TinyWall is in maintenance mode and my responses are often delayed. Nevertheless all issues and requests are looked at. 

New features are more likely to get implemented if you provide the necessary code changes yourself. The process for that is the same as for most other projects here on GitHub, in short:
1. Fork the Project
1. Create your Feature Branch (`git checkout -b feature/AmazingFeature`)
1. Commit your Changes (`git commit -m 'Add some AmazingFeature'`)
1. Push to the Branch (`git push origin feature/AmazingFeature`)
1. Open a Pull Request on GitHub

For complex features or large changes, please contact me first if your changes are still within the vision of TinyWall staying small, efficient and simple.

If your goal with forking is not code contribution but to build and distribute your own binaries, please choose a name dissimilar to "TinyWall" to avoid confusing users.

## License

| Contents in                     | Maintainer   | Origin                                                                                                                                | License                  |
|---------------------------------|--------------|---------------------------------------------------------------------------------------------------------------------------------------|--------------------------|
| Microsoft.Samples\TaskDialog\   | KevinGre     | [link](https://www.codeproject.com/Articles/17026/TaskDialog-for-WinForms)  ([archive.org](https://web.archive.org/web/20250211033156/https://www.codeproject.com/Articles/17026/TaskDialog-for-WinForms))                                                          | Public Domain            |
| Microsoft.Samples\Privilege.cs  | Mark Novak   | [link](https://learn.microsoft.com/en-us/archive/msdn-magazine/2005/march/using-net-making-privileges-reliable-secure-and-efficient)  | see Privilege.cs.LICENSE |
| DarkModeCS.cs                   | BlueMystic   | [link](https://github.com/BlueMystical/Dark-Mode-Forms)                                                                               | MIT                      |
| Everything else                 | Károly Pados | [this repo](https://github.com/pylorak/TinyWall)                                                                                      | GPLv3                    |

## Contact

Károly Pados - find e-mail at the bottom of the project website

Website: <https://tinywall.pados.hu>

GitHub: <https://github.com/pylorak/tinywall>
