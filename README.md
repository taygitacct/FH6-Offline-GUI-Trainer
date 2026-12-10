# FH6 Offline GUI Trainer

A lightweight, single-executable Windows desktop GUI trainer for **Forza Horizon 6** (single-player / offline use only), written in C# (WinForms, .NET Framework 4.x).

> **Warning:** For **offline, single-player use only**. Modifying game memory or internal SQLite tables can cause crashes or inconsistent save states. Never use this tool in online or multiplayer modes.

---

## Why C# (WinForms)

Among C#, Rust, and Python, **C# on .NET Framework 4.x** compiles directly with the `csc.exe` already included with Windows and Visual Studio into a single, self-contained ~70 KB `x64` executable—no external runtime bundling (unlike Python/PyInstaller) and no extra toolchain setup (unlike Rust/Cargo)—while preserving direct Win32 P/Invoke access (`kernel32.dll`, `psapi.dll`, `advapi32.dll`, `user32.dll`).

---

## Features & Hotkeys

All options can be toggled or triggered directly from the **GUI** or using **in-game hotkeys** (active only while Forza Horizon 6 is the foreground window):

| Hotkey | Feature | Type | Default Value |
| :--- | :--- | :--- | :--- |
| `F1` | Credits | Toggle + Editable | `999999999` |
| `F2` | Wheelspins | Toggle + Editable | `999` |
| `F3` | Super Wheelspins | Toggle + Editable | `999` |
| `F4` | Skill Points | Toggle + Editable | `999` |
| `F5` | Grant XP | One-shot + Editable | `1000000` |
| `F6` | Unlock All Cars & Free Prices | One-shot (SQL) | — |
| `F7` | Free Upgrades (All 47 Tables) | One-shot (SQL) | — |
| `F8` | Physics Boost (Torque x2, Drag x0.5, Grip x3) | Toggle (SQL) | — |
| `F9` | No Skill Break | Toggle | — |
| `F10` | Drift Score Multiplier | Toggle + Editable | `10` |
| `F11` | Sell Payout Multiplier | Toggle + Editable | `10` |
| `F12` | Freeze AI *(Experimental)* | Toggle | — |
| `HOME` | Autoshow Visibility Unlock | One-shot (SQL) | — |
| `END` | Revert All SQL Edits | One-shot (SQL) | — |
| `DEL` | Exit & Restore Hooks / SQL | Exit | — |

> **Tip for Grant XP (`F5`):** Earn a small amount of XP in-game after attaching so the trainer can capture the XP owner pointer before granting XP.

---

## Building from Source

Place `FH6Trainer.cs`, `app.manifest`, and `FH6Trainer.ico` in the same directory, then run **one** of the following commands:

### Standard Command Prompt (`cmd.exe` or PowerShell)
```bat
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe /nologo /platform:x64 /target:winexe /optimize /r:System.Windows.Forms.dll /r:System.Drawing.dll /out:FH6Trainer.exe /win32manifest:app.manifest /win32icon:FH6Trainer.ico FH6Trainer.cs
```

### Developer Command Prompt for Visual Studio
```bat
csc /nologo /platform:x64 /target:winexe /optimize /r:System.Windows.Forms.dll /r:System.Drawing.dll /out:FH6Trainer.exe /win32manifest:app.manifest /win32icon:FH6Trainer.ico FH6Trainer.cs
```

### Compiler Flags Explained
- `/platform:x64` — Builds a 64-bit PE32+ executable matching the 64-bit game process.
- `/target:winexe` — Builds a GUI application with no background console window.
- `/r:System.Windows.Forms.dll /r:System.Drawing.dll` — Links the .NET WinForms UI libraries.
- `/win32manifest:app.manifest` — Embeds the `requireAdministrator` UAC manifest.
- `/win32icon:FH6Trainer.ico` — Embeds the application icon.

---

## Security & Safety Design

- **Least-Privilege Process Access:** Requests `PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_VM_WRITE` (`0x043A`) instead of `PROCESS_ALL_ACCESS`.
- **Clean Restoration on Exit:** Closing the window or pressing `DEL` automatically restores all memory hooks, the CRC pointer, and any active SQL modifications (including per-table upgrade price backups).
- **Scoped Hotkey Polling:** Hotkeys only fire when the foreground window belongs to the attached `ForzaHorizon6` process, and key state is cleared when focus leaves the game.

---

## License & Credits

Licensed under **GPL-3.0**.

Author: Gemini
Based on open-source work:
- `changcheng967/FH6-AllInOne-Trainer` (hook engine, CRC bypass, shellcode)
- AOB signatures by: `paris' club`, `ForzaMods`, `matkhl`, `Omkmakwana`, `Chaarkor`
