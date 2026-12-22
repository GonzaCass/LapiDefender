# LapiDefender

<p align="center">
  <img src="docs/icon.png" alt="LapiDefender Icon" width="88" />
</p>

<p align="center">
  <strong>English</strong> · <a href="README.es.md">Español</a>
</p>

**LapiDefender** is a Windows malware cleaner written in **Rust**, with an 8-bit retro interface. It is built mainly against the **ClickFix** trick. A fake page (captcha, "verify you are human", Chrome error) asks you to press <kbd>Win</kbd> + <kbd>R</kbd>, paste a command and hit Enter. That command downloads a stealer that takes saved passwords, cookies and open sessions.

The interface is in Spanish.

![LapiDefender](docs/screenshot.png)

## Features

- **Quick, full-drive or folder scans:**
  - The quick scan checks Downloads, Desktop, startup folders, AppData, ProgramData, Temp and the executables of running programs.
  - You can also scan every fixed drive, or a single file or folder such as a USB stick.
- **Drag and drop or right-click:** drop files or folders on the window, or right-click → **Analizar con LapiDefender** (on Windows 11, under "Show more options").
- **File card with VirusTotal:** scanning a single file shows its SHA-256 hash, whether it has a valid digital signature and a link to its VirusTotal report. With your free API key, the result shows inside the app. Only the hash is sent, never the file.
- **Summary before anything moves:** every finding shows what it is, where it is and why it was flagged. Only the files you confirm are isolated.
- **Reversible quarantine:** files are stored as inert data in `%LOCALAPPDATA%\LapiDefender\Quarantine` and can be restored to their original location.
- **Win+R and system review (read-only):**
  - Checks the Win+R history, Run and RunOnce entries, the Startup folder, services, scheduled tasks, hidden autostarts (Winlogon, debuggers and WMI), forced Chrome, Edge and Brave policies, and Defender and PowerShell events.
  - Warns when Defender is off or has exclusions, and when the `hosts` file blocks security sites.
  - Flags encoded commands, download-and-run one-liners, hidden interpreters and scripts in temporary folders.
- **Before and after ("Antes y después"):**
  - Saves a snapshot of the system the first time you open it, and you can take more. Comparing shows what was added, what changed and what is gone.
  - Compares startup programs, tasks, services, drivers, installed programs, Chrome, Edge and Brave extensions and policies, proxy, DNS, `hosts` and Windows protection.
  - Snapshots are plain text stored in `%LOCALAPPDATA%\LapiDefender\Snapshots`. If the PC was already infected when one was taken, that does not show up as a change.
- **Memory and drivers:**
  - Shows private code regions in accessible processes, drivers registered in user-writable locations, and code-integrity events.
  - Notices that also appear in legitimate apps are grouped separately.
- **Repairs with backup:**
  - Removes forced homepages, search engines, proxies and extensions from Chrome, Edge and Brave.
  - Disables startup entries, tasks and services that launch a quarantined file or a suspicious command, and restores the normal Windows desktop startup.
  - Every change asks for confirmation, keeps a backup and can be undone. System-wide ones require administrator rights.
- **Recovery:**
  - From a trusted Windows, inspects another mounted installation (drivers, Temp and the SYSTEM registry hive) or an EFI partition.
  - The running Windows volume stays protected.
- **"¿Me robaron?" guide (Was I robbed?):**
  - Lists the steps to take from another device: change your email password, sign out of every session, turn on two-step verification and contact your bank.
  - Has shortcuts to the session pages of Google, Microsoft, Instagram, Facebook, Steam and Discord.
- **Automatic definitions:**
  - On startup it checks the ESET Research SHA-256 catalog and keeps the last valid copy. Without a connection it scans with the bundled database.
  - Custom `.hsb` signatures and YARA rules can be added from **Ajustes** (Settings).
- **Automatic updates:** checks GitHub Releases on startup and, in one click, installs the update silently; LapiDefender reopens by itself.

![Before and after: what changed in the system](docs/screenshot-changes.png)

![Was I robbed? guide](docs/screenshot-guide.png)

## Coverage

- **Bundled database:** 5,026 SHA-256 hashes and two YARA rules.
- **Families covered:** Lumma, RedLine, StealC, Emotet and RansomHub, plus BlackLotus indicators and a ClickFix campaign that uses a fake browser extension. Sources: [ESET Research](https://github.com/eset/malware-ioc) and [Microsoft Threat Intelligence](https://www.microsoft.com/en-us/security/blog/2026/12/08/clickfix-campaign-targets-crypto-users-with-ai-coding-agent/).
- **YARA rules:** run by the open-source [Boreal](https://github.com/vthib/boreal) engine.
- **Built-in heuristics:** flag suspicious executables and scripts. Anything that is not an exact match is marked "para revisar" (to review), is never isolated automatically, and a validly signed executable is never flagged by heuristics alone.

LapiDefender **does not replace a real-time antivirus**: keep Microsoft Defender turned on.

## Download

Download from [Releases](https://github.com/GonzaCass/LapiDefender/releases/latest):

- `LapiDefender-Setup-1.6.0.exe`: installs per user into `%LOCALAPPDATA%\Programs\LapiDefender` and uninstalls from Windows Settings.
- `LapiDefender-1.6.0-portable-windows-x64.exe`: no installation needed.

**Requirements:** Windows 10 / 11 (x64) with WebView2, which comes pre-installed on Windows.

**Administrator rights:**
- On launch, LapiDefender shows the Windows prompt to run as administrator, so it can check system folders, all users' scheduled tasks and security events.
- If you cancel the prompt, it keeps running as a standard user.
- The prompt can be turned off in **Ajustes** (Settings).

## Command line

With output redirected, the executable works as a console tool: it does not modify the system or ask for elevation.

```powershell
LapiDefender.exe analizar [path]      # JSON with findings
LapiDefender.exe analizar --completo  # all fixed drives
LapiDefender.exe diagnostico --json   # system review
LapiDefender.exe reparaciones         # what can be repaired, without changing anything
LapiDefender.exe foto                 # save how the system looks now
LapiDefender.exe cambios              # compare the system with the last snapshot
LapiDefender.exe integridad           # memory, drivers and code-integrity events
LapiDefender.exe recuperacion E:\     # another mounted Windows installation
LapiDefender.exe recuperacion-efi S:\ # a mounted EFI partition
```

## Build from source

```powershell
cargo test --release --locked
cargo build --release --locked
& "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe" installer\lapidefender.iss
```

The interface is built with React and Tailwind in `web/`. Its output is committed in `ui/app`, so you only need Node to change it: run `npm install` and `npm run build` inside `web/`, then `cargo build`.

The executable is written to `target/release/LapiDefender.exe`.

## Licenses

- **LapiDefender:** [MIT](LICENSE).
- **ESET Research hashes:** BSD license ([assets/signatures/LICENSE-ESET.txt](assets/signatures/LICENSE-ESET.txt)).
- **Third-party components:** [Boreal](assets/LICENSE-BOREAL.txt), [Notatin](assets/LICENSE-NOTATIN.txt) and [ureq](assets/LICENSE-UREQ.txt).
