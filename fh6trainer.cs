// ============================================================================
//  FH6 Offline GUI Trainer — Forza Horizon 6 (Single-Player / Offline Only)
// ============================================================================
//
//  WARNING: OFFLINE and SINGLE-PLAYER use only. Modifying game memory or
//  internal database tables can cause crashes or inconsistent save states.
//  Never use in online or multiplayer modes.
//
//  License: GPL-3.0 (same as the original reference project).
//  Author: Gemini
//  Based on open-source work:
//    - changcheng967/FH6-AllInOne-Trainer (hook engine, CRC bypass, shellcode)
//    - AOB signatures by: paris' club, ForzaMods, matkhl, Omkmakwana, Chaarkor
//
//  Compile (x64 WinForms GUI executable):
//    C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe ^
//        /nologo /platform:x64 /target:winexe /optimize ^
//        /r:System.Windows.Forms.dll /r:System.Drawing.dll ^
//        /out:FH6Trainer.exe /win32manifest:app.manifest ^
//        /win32icon:FH6Trainer.ico FH6Trainer.cs
// ============================================================================

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace FH6Trainer
{
    // ========================================================================
    //  Win32 P/Invoke
    // ========================================================================
    internal static class Native
    {
        public const uint PROCESS_CREATE_THREAD = 0x0002;
        public const uint PROCESS_VM_OPERATION = 0x0008;
        public const uint PROCESS_VM_READ = 0x0010;
        public const uint PROCESS_VM_WRITE = 0x0020;
        public const uint PROCESS_QUERY_INFORMATION = 0x0400;
        public const uint PROCESS_TRAINER_ACCESS =
            PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
            PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_VM_WRITE;

        public const uint MEM_COMMIT = 0x00001000;
        public const uint MEM_RESERVE = 0x00002000;
        public const uint MEM_RELEASE = 0x00008000;
        public const uint PAGE_EXECUTE_READ = 0x20;
        public const uint PAGE_EXECUTE_READWRITE = 0x40;
        public const uint PAGE_EXECUTE_WRITECOPY = 0x80;
        public const uint PAGE_READWRITE = 0x04;
        public const uint PAGE_WRITECOPY = 0x08;
        public const uint PAGE_READONLY = 0x02;
        public const uint PAGE_NOACCESS = 0x01;
        public const uint PAGE_GUARD = 0x100;

        [StructLayout(LayoutKind.Sequential)]
        public struct MemoryBasicInformation64
        {
            public ulong BaseAddress;
            public ulong AllocationBase;
            public uint AllocationProtect;
            public uint __alignment1;
            public ulong RegionSize;
            public uint State;
            public uint Protect;
            public uint Type;
            public uint __alignment2;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool CloseHandle(IntPtr h);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool ReadProcessMemory(IntPtr h, IntPtr addr,
            [Out] byte[] buf, UIntPtr size, out UIntPtr read);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool WriteProcessMemory(IntPtr h, IntPtr addr,
            byte[] buf, UIntPtr size, out UIntPtr written);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr VirtualAllocEx(IntPtr h, IntPtr addr,
            UIntPtr size, uint allocType, uint protect);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool VirtualFreeEx(IntPtr h, IntPtr addr,
            UIntPtr size, uint freeType);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool VirtualProtectEx(IntPtr h, IntPtr addr,
            UIntPtr size, uint newProtect, out uint oldProtect);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern UIntPtr VirtualQueryEx(IntPtr h, UIntPtr addr,
            out MemoryBasicInformation64 buf, UIntPtr len);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr CreateRemoteThread(IntPtr h, IntPtr attrs,
            uint stack, IntPtr start, IntPtr param, uint flags, out uint tid);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern uint WaitForSingleObject(IntPtr h, uint ms);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool GetExitCodeThread(IntPtr h, out uint code);

        // psapi
        public const uint LIST_MODULES_ALL = 0x03;

        [DllImport("psapi.dll", SetLastError = true)]
        public static extern bool EnumProcessModulesEx(IntPtr h, [Out] IntPtr[] mods,
            uint cb, out uint needed, uint flag);

        [StructLayout(LayoutKind.Sequential)]
        public struct MODULEINFO
        {
            public IntPtr lpBaseOfDll;
            public uint SizeOfImage;
            public IntPtr EntryPoint;
        }

        [DllImport("psapi.dll", SetLastError = true)]
        public static extern bool GetModuleInformation(IntPtr h, IntPtr mod,
            out MODULEINFO info, uint cb);

        [DllImport("psapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern uint GetModuleBaseName(IntPtr h, IntPtr mod,
            [Out] StringBuilder name, uint size);

        [DllImport("psapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern uint GetModuleFileNameEx(IntPtr h, IntPtr mod,
            [Out] StringBuilder name, uint size);

        // Token privileges
        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern bool OpenProcessToken(IntPtr proc, uint access, out IntPtr token);

        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern bool LookupPrivilegeValue(string system, string name, out LUID luid);

        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll,
            ref TOKEN_PRIVILEGES newState, uint bufLen, IntPtr prev, IntPtr retLen);

        [DllImport("kernel32.dll")]
        public static extern IntPtr GetCurrentProcess();

        [StructLayout(LayoutKind.Sequential)]
        public struct LUID { public uint LowPart; public int HighPart; }

        [StructLayout(LayoutKind.Sequential)]
        public struct TOKEN_PRIVILEGES { public uint Count; public LUID Luid; public uint Attr; }

        public const uint SE_PRIVILEGE_ENABLED = 0x00000002;
        public const uint TOKEN_ADJUST_PRIVILEGES = 0x0020;
        public const uint TOKEN_QUERY = 0x0008;
        public const string SE_DEBUG_NAME = "SeDebugPrivilege";

        [DllImport("user32.dll")]
        public static extern short GetAsyncKeyState(int key);

        [DllImport("user32.dll")]
        public static extern IntPtr GetForegroundWindow();

        [DllImport("user32.dll", SetLastError = true)]
        public static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint pid);

        public static bool IsExecutable(uint protect)
        {
            if ((protect & PAGE_NOACCESS) != 0 || (protect & PAGE_GUARD) != 0) return false;
            return (protect & (PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
        }

        public static void EnableDebugPrivilege()
        {
            IntPtr token;
            if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out token)) return;
            try
            {
                LUID luid;
                if (!LookupPrivilegeValue(null, SE_DEBUG_NAME, out luid)) return;
                var tp = new TOKEN_PRIVILEGES { Count = 1, Luid = luid, Attr = SE_PRIVILEGE_ENABLED };
                AdjustTokenPrivileges(token, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
            }
            finally { CloseHandle(token); }
        }

        /// <summary>
        /// Locates the main FH6 module via Win32. Works on UWP/Store builds
        /// where Process.MainModule throws AccessDenied.
        /// </summary>
        public static IntPtr FindMainModule(IntPtr h, string prefix, out uint size, out string path)
        {
            size = 0; path = "";
            var mods = new IntPtr[1024];
            uint needed;
            if (!EnumProcessModulesEx(h, mods, (uint)(mods.Length * IntPtr.Size), out needed, LIST_MODULES_ALL))
                return IntPtr.Zero;
            var count = (int)(needed / IntPtr.Size);
            var sb = new StringBuilder(1024);
            for (var i = 0; i < count && i < mods.Length; i++)
            {
                sb.Length = 0;
                if (GetModuleBaseName(h, mods[i], sb, (uint)sb.Capacity) == 0) continue;
                if (!sb.ToString().StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) continue;
                var info = new MODULEINFO();
                if (!GetModuleInformation(h, mods[i], out info, (uint)Marshal.SizeOf(typeof(MODULEINFO)))) continue;
                sb.Length = 0;
                GetModuleFileNameEx(h, mods[i], sb, (uint)sb.Capacity);
                size = info.SizeOfImage;
                path = sb.ToString();
                return mods[i];
            }
            return IntPtr.Zero;
        }
    }

    // ========================================================================
    //  Virtual Key Codes
    // ========================================================================
    internal static class VK
    {
        public const int F1 = 0x70, F2 = 0x71, F3 = 0x72, F4 = 0x73, F5 = 0x74,
                         F6 = 0x75, F7 = 0x76, F8 = 0x77, F9 = 0x78, F10 = 0x79,
                         F11 = 0x7A, F12 = 0x7B;
        public const int END = 0x23, DELETE = 0x2E, HOME = 0x24;
    }

    // ========================================================================
    //  Utilities
    // ========================================================================
    internal static class Util
    {
        public static string Hex(ulong v) { return "0x" + v.ToString("X"); }
    }

    // ========================================================================
    //  AOB Pattern Scanner ("?" or "??" = wildcard)
    // ========================================================================
    internal static class Pattern
    {
        public static int[] Parse(string sig)
        {
            var parts = sig.Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
            var r = new int[parts.Length];
            for (var i = 0; i < parts.Length; i++)
            {
                if (parts[i] == "?" || parts[i] == "??") r[i] = -1;
                else r[i] = int.Parse(parts[i], System.Globalization.NumberStyles.HexNumber);
            }
            return r;
        }

        public static List<int> FindAll(byte[] data, int[] pattern, int max)
        {
            var list = new List<int>();
            if (pattern.Length == 0 || data.Length < pattern.Length) return list;
            var end = data.Length - pattern.Length;
            for (var i = 0; i <= end; i++)
            {
                var ok = true;
                for (var j = 0; j < pattern.Length; j++)
                {
                    if (pattern[j] != -1 && data[i + j] != pattern[j]) { ok = false; break; }
                }
                if (ok)
                {
                    list.Add(i);
                    if (list.Count >= max) break;
                }
            }
            return list;
        }
    }

    // ========================================================================
    //  Profile Hook Catalog (AOB signatures + ASM stubs)
    //  Ported from FH6Mod.Cheats.RuntimeHook.ProfileFeatureCatalog
    // ========================================================================
    internal class HookDesc
    {
        public string Key;
        public string Name;
        public string Signature;
        public string[] AltSignatures;
        public int MatchOffset;       // offset within the AOB match
        public bool ResolveCallTarget;
        public int CallTargetOffset;
        public int HookSize;
        public byte[] ExpectedOriginal;
        public int ToggleOffset;
        public int ValueOffset;       // -1 = no numeric value field
        public byte[] Asm;
        public Tuple<int, int, int>[] OriginalRegions;  // (asmOffset, origOffset, len)
        public bool Experimental;

        public HookDesc(string key, string name, string sig, int hookSize,
            byte[] expected, byte[] asm, int toggle, int value,
            int matchOffset, Tuple<int, int, int>[] regions)
        {
            Key = key; Name = name; Signature = sig; HookSize = hookSize;
            ExpectedOriginal = expected; Asm = asm;
            ToggleOffset = toggle; ValueOffset = value;
            MatchOffset = matchOffset; OriginalRegions = regions;
            AltSignatures = new string[0];
            Experimental = false;
        }
    }

    internal static class Features
    {
        // ---------------- Credits (paris' club: CALL-resolution) ------------
        public static HookDesc Credits()
        {
            return new HookDesc(
                "Credits", "Credits",
                "E8 ? ? ? ? 89 84 ? ? ? ? ? 4C 8D ? ? ? ? ? 48 8B",
                6, new byte[] { 72, 139, 79, 8, 51, 210 },
                new byte[] {
                    72, 139, 79, 8, 128, 61, 38, 0, 0, 0,
                    1, 117, 29, 72, 139, 84, 36, 32, 72, 184,
                    67, 114, 101, 100, 105, 116, 115, 0, 72, 57,
                    66, 180, 117, 8, 139, 21, 10, 0, 0, 0,
                    137, 23, 49, 210,
                },
                49, 50, 0,
                new[] { Tuple.Create(0, 0, 4), Tuple.Create(42, 4, 2) })
            {
                ResolveCallTarget = true,
                CallTargetOffset = 24,
            };
        }

        // ---------------- Wheelspins ---------------------------------------
        public static HookDesc Wheelspins()
        {
            return new HookDesc(
                "Wheelspins", "Wheelspins",
                "48 89 5C 24 08 57 48 83 EC 20 48 8B FA 33 D2 48 8B 4F 10",
                5, new byte[] { 51, 210, 139, 95, 8 },
                new byte[] {
                    128, 61, 21, 0, 0, 0, 1, 117, 9, 139,
                    21, 14, 0, 0, 0, 137, 87, 8, 51, 210,
                    139, 95, 8,
                },
                28, 29, 28,
                new[] { Tuple.Create(18, 0, 5) });
        }

        // ---------------- Super Wheelspins ---------------------------------
        public static HookDesc SuperWheelspins()
        {
            return new HookDesc(
                "SuperWheelspins", "Super Wheelspins",
                "48 89 5C 24 08 57 48 83 EC 20 48 8B FA 33 D2 48 8B 4F 18",
                5, new byte[] { 51, 210, 139, 95, 16 },
                new byte[] {
                    128, 61, 21, 0, 0, 0, 1, 117, 9, 139,
                    21, 14, 0, 0, 0, 137, 87, 16, 51, 210,
                    139, 95, 16,
                },
                28, 29, 28,
                new[] { Tuple.Create(18, 0, 5) });
        }

        // ---------------- Skill Points -------------------------------------
        public static HookDesc SkillPoints()
        {
            return new HookDesc(
                "SkillPoints", "Skill Points",
                "85 D2 78 32 48 89 5C 24 08 57 48 83 EC 20 8B DA 48 8B F9 48 8B 49 48",
                5, new byte[] { 51, 210, 137, 95, 64 },
                new byte[] {
                    128, 61, 18, 0, 0, 0, 1, 117, 6, 139,
                    29, 11, 0, 0, 0, 51, 210, 137, 95, 64,
                },
                25, 26, 34,
                new[] { Tuple.Create(15, 0, 5) });
        }

        // ---------------- Drift Score Multiplier ---------------------------
        public static HookDesc DriftScoreMultiplier()
        {
            return new HookDesc(
                "DriftScoreMultiplier", "Drift Score Multiplier",
                "E8 ? ? ? ? F3 0F ? ? 0F 28 ? ? ? 0F 28",
                9, new byte[] { 243, 15, 88, 247, 15, 40, 124, 36, 32 },
                new byte[] {
                    128, 61, 24, 0, 0, 0, 1, 117, 8, 243,
                    15, 89, 61, 15, 0, 0, 0, 243, 15, 88,
                    247, 15, 40, 124, 36, 32,
                },
                31, 32, 5,
                new[] { Tuple.Create(17, 0, 9) });
        }

        // ---------------- No Skill Break -----------------------------------
        public static HookDesc NoSkillBreak()
        {
            return new HookDesc(
                "NoSkillBreak", "No Skill Break",
                "0F B6 ? 40 38 ? ? ? ? ? 74 ? 84 C0",
                10, new byte[] { 15, 182, 240, 64, 56, 171, 116, 2, 0, 0 },
                new byte[] {
                    128, 61, 19, 0, 0, 0, 1, 117, 2, 48,
                    192, 15, 182, 240, 64, 56, 171, 116, 2, 0,
                    0,
                },
                26, -1, 0,
                new[] { Tuple.Create(11, 0, 10) });
        }

        // ---------------- Sell Factor (payout) ------------------------------
        public static HookDesc SellFactor()
        {
            return new HookDesc(
                "SellFactor", "Sell Payout Multiplier",
                "44 8B ? ? ? ? ? 33 D2 48 8B ? ? ? ? ? E8 ? ? ? ? 90",
                7, new byte[] { 68, 139, 183, 8, 1, 0, 0 },
                new byte[] {
                    68, 139, 183, 8, 1, 0, 0, 128, 61, 14,
                    0, 0, 0, 1, 117, 7, 68, 139, 53, 6,
                    0, 0, 0,
                },
                28, 29, 0,
                new[] { Tuple.Create(0, 0, 7) });
        }

        // ---------------- Freeze AI ----------------------------------------
        public static HookDesc FreezeAI()
        {
            return new HookDesc(
                "FreezeAI", "Freeze AI",
                "F3 0F 10 81 5C 01 00 00 0F 11 89 90 01 00 00 F3 0F 10 8A 5C 01 00 00",
                8, new byte[] { 243, 15, 16, 129, 92, 1, 0, 0 },
                new byte[] {
                    128, 61, 18, 0, 0, 0, 1,
                    117, 3,
                    195,
                    144, 144, 144,
                    243, 15, 16, 129, 92, 1, 0, 0,
                },
                25, -1, 0,
                new[] { Tuple.Create(13, 0, 8) })
            { Experimental = true };
        }

        public static List<HookDesc> All()
        {
            return new List<HookDesc>
            {
                Credits(), Wheelspins(), SuperWheelspins(), SkillPoints(),
                DriftScoreMultiplier(), NoSkillBreak(), SellFactor(), FreezeAI(),
            };
        }
    }

    // ========================================================================
    //  Engine — attaches to process, reads/writes memory, manages hooks & CRC
    // ========================================================================
    internal class Engine : IDisposable
    {
        private IntPtr _handle = IntPtr.Zero;
        private Process _process;
        private ulong _mainBase;
        private int _mainSize;

        private readonly object _lock = new object();
        private readonly Dictionary<string, Detour> _hooks = new Dictionary<string, Detour>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<ulong> _hookedAddresses = new HashSet<ulong>();
        private readonly Dictionary<string, ulong> _preResolved = new Dictionary<string, ulong>(StringComparer.OrdinalIgnoreCase);
        private bool _preResolvedDone;

        // XP
        private ulong _xpOwnerStorage;
        private ulong _xpAddFunction;
        private bool _xpHookInstalled;

        // CRC bypass
        private bool _crcActive;
        private ulong _crcPtrAddr;
        private ulong _crcOrigPtr;
        private ulong _crcRetAddr;
        private System.Threading.Timer _crcTimer;
        private int _crcTickRunning;

        public bool IsAttached { get { return _handle != IntPtr.Zero && _process != null && !_process.HasExited; } }
        public ulong MainBase { get { return _mainBase; } }
        public int MainSize { get { return _mainSize; } }
        public IntPtr Handle { get { return _handle; } }
        public ulong XpAddFunction { get { return _xpAddFunction; } }

        public Action<string> OnLog;

        public void L(string msg)
        {
            if (OnLog != null) OnLog(msg);
        }

        // ==================== ATTACH / DETACH ====================
        public bool Attach(int pid)
        {
            if (_handle != IntPtr.Zero) Detach();

            Native.EnableDebugPrivilege();
            var h = Native.OpenProcess(Native.PROCESS_TRAINER_ACCESS, false, (uint)pid);
            if (h == IntPtr.Zero)
            {
                L("OpenProcess failed. Is the trainer running as Administrator?");
                return false;
            }

            Process p;
            try { p = Process.GetProcessById(pid); }
            catch (Exception ex)
            {
                L("GetProcessById failed: " + ex.Message);
                Native.CloseHandle(h);
                return false;
            }

            // Fast path: .NET MainModule
            try
            {
                var m = p.MainModule;
                _handle = h; _process = p;
                _mainBase = (ulong)m.BaseAddress.ToInt64();
                _mainSize = m.ModuleMemorySize;
                L("Attached PID " + pid + " (managed) base=" + Util.Hex(_mainBase) + " size=" + _mainSize);
                return true;
            }
            catch (Exception ex)
            {
                L("MainModule denied (likely UWP/Store build) — using Win32 fallback. " + ex.Message);
            }

            uint size; string path;
            var mod = Native.FindMainModule(h, "ForzaHorizon6", out size, out path);
            if (mod == IntPtr.Zero)
            {
                p.Dispose();
                Native.CloseHandle(h);
                L("Could not locate ForzaHorizon6 module via Win32 fallback.");
                return false;
            }

            _handle = h; _process = p;
            _mainBase = (ulong)mod.ToInt64();
            _mainSize = (int)size;
            L("Attached PID " + pid + " (Win32 fallback) base=" + Util.Hex(_mainBase) + " size=" + _mainSize + " file=" + path);
            return true;
        }

        public void Detach()
        {
            StopCrcTimer();
            RestoreCrcPointer();
            RestoreHooks();

            _xpHookInstalled = false;
            _xpOwnerStorage = 0;
            _xpAddFunction = 0;
            _preResolvedDone = false;
            _preResolved.Clear();

            if (_process != null) { try { _process.Dispose(); } catch { } }
            _process = null;
            if (_handle != IntPtr.Zero) Native.CloseHandle(_handle);
            _handle = IntPtr.Zero;
            _mainBase = 0; _mainSize = 0;
            _crcActive = false;
        }

        public void Dispose() { Detach(); }

        // ==================== READ / WRITE ====================
        public byte[] ReadBytes(ulong addr, int len)
        {
            if (len <= 0) return new byte[0];
            var buf = new byte[len];
            UIntPtr read;
            if (!Native.ReadProcessMemory(_handle, new IntPtr((long)addr), buf, (UIntPtr)(ulong)len, out read))
                return new byte[0];
            var got = (int)(uint)read;
            if (got == len) return buf;
            if (got <= 0) return new byte[0];
            var trim = new byte[got];
            Buffer.BlockCopy(buf, 0, trim, 0, got);
            return trim;
        }

        public ulong ReadUInt64(ulong addr)
        {
            var b = ReadBytes(addr, 8);
            return b.Length < 8 ? 0UL : BitConverter.ToUInt64(b, 0);
        }

        public int ReadInt32(ulong addr)
        {
            var b = ReadBytes(addr, 4);
            return b.Length < 4 ? 0 : BitConverter.ToInt32(b, 0);
        }

        public void WriteBytes(ulong addr, byte[] data)
        {
            UIntPtr written;
            if (!Native.WriteProcessMemory(_handle, new IntPtr((long)addr), data, (UIntPtr)(ulong)data.Length, out written)
                || (ulong)written != (ulong)data.Length)
                throw new InvalidOperationException("WriteProcessMemory @ " + Util.Hex(addr) + " failed.");
        }

        public void WriteByte(ulong addr, byte v) { WriteBytes(addr, new byte[] { v }); }
        public void WriteInt32(ulong addr, int v) { WriteBytes(addr, BitConverter.GetBytes(v)); }
        public void WriteUInt64(ulong addr, ulong v) { WriteProtected(addr, BitConverter.GetBytes(v)); }

        public void WriteProtected(ulong addr, byte[] data)
        {
            uint oldProtect;
            if (!Native.VirtualProtectEx(_handle, new IntPtr((long)addr), (UIntPtr)(ulong)data.Length,
                Native.PAGE_EXECUTE_READWRITE, out oldProtect))
                throw new InvalidOperationException("VirtualProtectEx failed.");
            try { WriteBytes(addr, data); }
            finally
            {
                uint ignored;
                Native.VirtualProtectEx(_handle, new IntPtr((long)addr), (UIntPtr)(ulong)data.Length, oldProtect, out ignored);
            }
        }

        public bool IsExecutableAddr(ulong addr)
        {
            var mbi = new Native.MemoryBasicInformation64();
            var ret = Native.VirtualQueryEx(_handle, (UIntPtr)addr, out mbi,
                (UIntPtr)(ulong)Marshal.SizeOf(typeof(Native.MemoryBasicInformation64)));
            if (ret == UIntPtr.Zero) return false;
            return Native.IsExecutable(mbi.Protect);
        }

        // ==================== PROFILE HOOKS ====================
        private class Detour
        {
            public string Name;
            public ulong Address;
            public ulong DetourAddress;
            public int Size;
            public int ToggleOffset;
            public byte[] Original;
            public byte[] Patch;
        }

        /// <summary>
        /// Pre-resolves all hook targets before installing any patches so that
        /// earlier hooks do not corrupt nearby AOB signatures (Wheelspins and
        /// SkillPoints share a function 12 bytes apart).
        /// </summary>
        private void EnsurePreResolved()
        {
            if (_preResolvedDone) return;
            _preResolvedDone = true;

            var bytes = ReadBytes(_mainBase, _mainSize);
            if (bytes.Length == 0) return;

            L("Pre-resolving all hook targets...");
            foreach (var desc in Features.All())
            {
                if (_preResolved.ContainsKey(desc.Key)) continue;
                try
                {
                    var addr = FindHookTarget(bytes, desc);
                    _preResolved[desc.Key] = addr;
                }
                catch { /* non-fatal if an optional signature fails */ }
            }
            L("Pre-resolved " + _preResolved.Count + " target(s).");
        }

        private ulong FindHookTarget(byte[] bytes, HookDesc desc)
        {
            bool anyMatch = false, anyPatched = false;
            string firstMism = "";

            var sigs = new List<string> { desc.Signature };
            sigs.AddRange(desc.AltSignatures);

            foreach (var sig in sigs)
            {
                var pattern = Pattern.Parse(sig);
                foreach (var off in Pattern.FindAll(bytes, pattern, 128))
                {
                    anyMatch = true;
                    ulong hookAddr;
                    if (desc.ResolveCallTarget)
                    {
                        var callAddr = _mainBase + (ulong)off;
                        var head = ReadBytes(callAddr, 5);
                        if (head.Length < 5 || head[0] != 0xE8) continue;
                        var rel = BitConverter.ToInt32(head, 1);
                        hookAddr = (ulong)((long)(callAddr + 5) + rel + desc.CallTargetOffset);
                    }
                    else
                    {
                        hookAddr = (ulong)((long)_mainBase + off + desc.MatchOffset);
                    }

                    if (_hookedAddresses.Contains(hookAddr)) continue;

                    var original = ReadBytes(hookAddr, desc.HookSize);
                    if (original.Length < desc.HookSize) continue;
                    if (original.Length > 0 && original[0] == 0xE9)
                    {
                        L(desc.Name + ": match at " + Util.Hex(hookAddr) + " already patched by another tool.");
                        anyPatched = true;
                        continue;
                    }

                    // Validate struct offset range in MOV/ADD [rbx+disp32]
                    if (original.Length >= 6 && (original[0] == 0x89 || original[0] == 0x01) && original[1] == 0x83)
                    {
                        var so = BitConverter.ToInt32(original, 2);
                        if (so < 0 || so > 0x2000) continue;
                    }

                    if (StartsWith(original, desc.ExpectedOriginal))
                    {
                        L(desc.Name + ": exact match at " + Util.Hex(hookAddr));
                        _hookedAddresses.Add(hookAddr);
                        return hookAddr;
                    }

                    if (firstMism.Length == 0)
                        firstMism = "expected " + Fmt(desc.ExpectedOriginal) + ", actual " + Fmt(original);
                }
            }

            if (!anyMatch)
                throw new InvalidOperationException(desc.Name + ": signature not found in this build.");
            if (anyPatched)
                throw new InvalidOperationException(desc.Name + ": target already patched by another tool.");
            throw new InvalidOperationException(desc.Name + ": bytes do not match (game may have updated). " + firstMism);
        }

        private Detour CreateDetour(HookDesc desc, ulong hookAddr)
        {
            var original = ReadBytes(hookAddr, desc.HookSize);

            // NOP-sled mode (no code cave)
            if (desc.OriginalRegions.Length == 0)
            {
                var nop = desc.Asm;
                WriteProtected(hookAddr, nop);
                return new Detour
                {
                    Name = desc.Name,
                    Address = hookAddr,
                    DetourAddress = hookAddr,
                    Size = nop.Length,
                    ToggleOffset = desc.ToggleOffset,
                    Original = original,
                    Patch = nop,
                };
            }

            // Code-cave mode
            var asm = (byte[])desc.Asm.Clone();
            foreach (var region in desc.OriginalRegions)
            {
                var asmOff = region.Item1;
                var origOff = region.Item2;
                var len = region.Item3;
                if (asmOff + len <= asm.Length && origOff + len <= original.Length)
                {
                    for (var i = 0; i < len; i++)
                        asm[asmOff + i] = original[origOff + i];
                }
            }

            var valOff = desc.ValueOffset >= 0 ? desc.ValueOffset + 4 : 0;
            var caveSize = Math.Max(asm.Length + 5, Math.Max(desc.ToggleOffset + 1, valOff));
            var caveAddr = AllocateNear(hookAddr, caveSize);
            var cave = new byte[caveSize];
            Buffer.BlockCopy(asm, 0, cave, 0, asm.Length);
            var jmpBack = RelJump(caveAddr + (ulong)asm.Length, hookAddr + (ulong)desc.HookSize);
            Buffer.BlockCopy(jmpBack, 0, cave, asm.Length, jmpBack.Length);
            WriteBytes(caveAddr, cave);

            var hookPatch = RelJump(hookAddr, caveAddr, desc.HookSize);
            WriteProtected(hookAddr, hookPatch);

            return new Detour
            {
                Name = desc.Name,
                Address = hookAddr,
                DetourAddress = caveAddr,
                Size = caveSize,
                ToggleOffset = desc.ToggleOffset,
                Original = original,
                Patch = hookPatch,
            };
        }

        private Detour EnsureHook(HookDesc desc)
        {
            lock (_lock)
            {
                Detour existing;
                if (_hooks.TryGetValue(desc.Key, out existing)) return existing;
            }

            EnsureCrcBypass();
            EnsurePreResolved();

            ulong hookAddr;
            lock (_lock)
            {
                if (_preResolved.TryGetValue(desc.Key, out hookAddr))
                    L(desc.Name + ": using pre-resolved target at " + Util.Hex(hookAddr));
                else
                {
                    var bytes = ReadBytes(_mainBase, _mainSize);
                    if (bytes.Length == 0)
                        throw new InvalidOperationException("Failed to read main module.");
                    hookAddr = FindHookTarget(bytes, desc);
                }
            }

            var det = CreateDetour(desc, hookAddr);
            lock (_lock) _hooks[desc.Key] = det;
            L(desc.Name + " hook installed. target=" + Util.Hex(hookAddr) + " cave=" + Util.Hex(det.DetourAddress));
            return det;
        }

        public bool ApplyProfile(HookDesc desc, int value, bool enabled)
        {
            if (!IsAttached) { L("Not attached to Forza Horizon 6."); return false; }
            try
            {
                Detour det;
                lock (_lock)
                {
                    if (!enabled)
                    {
                        if (!_hooks.TryGetValue(desc.Key, out det)) return true;
                    }
                    else
                    {
                        det = EnsureHook(desc);
                    }
                }
                WriteByte(det.DetourAddress + (ulong)desc.ToggleOffset, (byte)(enabled ? 1 : 0));
                if (desc.ValueOffset >= 0)
                    WriteInt32(det.DetourAddress + (ulong)desc.ValueOffset, value);
                L(desc.Name + (enabled ? " ENABLED" : " DISABLED") +
                  (desc.ValueOffset >= 0 ? ", value=" + value : ""));
                return true;
            }
            catch (Exception ex)
            {
                L(desc.Name + " failed: " + ex.Message);
                return false;
            }
        }

        public bool IsHookEnabled(string key)
        {
            lock (_lock)
            {
                Detour det;
                if (!_hooks.TryGetValue(key, out det) || det.DetourAddress == 0 || det.ToggleOffset < 0) return false;
                var b = ReadBytes(det.DetourAddress + (ulong)det.ToggleOffset, 1);
                return b.Length == 1 && b[0] == 1;
            }
        }

        private void RestoreHooks()
        {
            lock (_lock)
            {
                bool alive = _process != null && !_process.HasExited;
                foreach (var det in _hooks.Values)
                {
                    try
                    {
                        if (_handle != IntPtr.Zero && alive)
                        {
                            WriteProtected(det.Address, det.Original);
                            if (det.DetourAddress != det.Address && det.DetourAddress != 0)
                                Native.VirtualFreeEx(_handle, new IntPtr((long)det.DetourAddress), UIntPtr.Zero, Native.MEM_RELEASE);
                        }
                    }
                    catch (Exception ex)
                    {
                        L("Failed to restore " + det.Name + ": " + ex.Message);
                    }
                }
                if (_hooks.Count > 0)
                    L(alive ? "Restored " + _hooks.Count + " hook(s)." : "Discarded stale hooks (game exited).");
                _hooks.Clear();
                _hookedAddresses.Clear();
            }
        }

        // ==================== CRC BYPASS ====================
        public void EnsureCrcBypass()
        {
            if (_crcActive) return;
            if (_mainBase == 0 || _mainSize <= 0) throw new InvalidOperationException("Main module not set.");

            var bytes = ReadBytes(_mainBase, _mainSize);
            if (bytes.Length == 0) throw new InvalidOperationException("Failed to read module for CRC bypass.");

            // Find a pure `ret` (0xC3) in executable memory
            int retOff = -1;
            var retPat = Pattern.Parse("C3");
            foreach (var o in Pattern.FindAll(bytes, retPat, 4096))
            {
                if (IsExecutableAddr(_mainBase + (ulong)o)) { retOff = o; break; }
            }
            if (retOff < 0) throw new InvalidOperationException("CRC bypass: ret stub not found.");

            var crcSig = "48 8B D9 48 8D 05 ? ? ? ? 48 89 01 E8 ? ? ? ? 48 8B CB 48 83 C4 20 5B E9";
            int crcOff = -1;
            foreach (var o in Pattern.FindAll(bytes, Pattern.Parse(crcSig), 1)) { crcOff = o; break; }
            if (crcOff < 0) throw new InvalidOperationException("CRC bypass: signature not found (game updated?).");

            var sigAddr = _mainBase + (ulong)crcOff;
            var leaStart = sigAddr + 3;
            var leaDisp = ReadInt32(leaStart + 3);
            var tableBase = leaStart + 7 + (ulong)leaDisp;
            var fnPtrAddr = tableBase + 48;
            var origFnPtr = ReadUInt64(fnPtrAddr);
            if (origFnPtr == 0) throw new InvalidOperationException("CRC bypass: function pointer is zero.");
            var retAddr = _mainBase + (ulong)retOff;

            WriteUInt64(fnPtrAddr, retAddr);
            _crcPtrAddr = fnPtrAddr;
            _crcOrigPtr = origFnPtr;
            _crcRetAddr = retAddr;
            _crcActive = true;
            StartCrcTimer();
            L("CRC bypass armed. ptr=" + Util.Hex(fnPtrAddr) + " ret=" + Util.Hex(retAddr));
        }

        private void StartCrcTimer()
        {
            if (_crcTimer == null)
                _crcTimer = new System.Threading.Timer(CrcTick, null, 10000, 10000);
        }

        private void StopCrcTimer()
        {
            var t = _crcTimer;
            _crcTimer = null;
            try { if (t != null) t.Dispose(); } catch { }
            while (Interlocked.CompareExchange(ref _crcTickRunning, 0, 0) != 0)
                Thread.Sleep(25);
        }

        private void CrcTick(object _)
        {
            if (Interlocked.Exchange(ref _crcTickRunning, 1) == 1) return;
            try
            {
                lock (_lock)
                {
                    if (!_crcActive || _handle == IntPtr.Zero || _process == null || _process.HasExited) return;
                    try
                    {
                        foreach (var det in _hooks.Values)
                            WriteProtected(det.Address, det.Original);
                        WriteUInt64(_crcPtrAddr, _crcOrigPtr);
                    }
                    catch (Exception ex) { L("CRC phase-1 (restore) failed: " + ex.Message); return; }
                }

                Thread.Sleep(1000);

                lock (_lock)
                {
                    if (!_crcActive || _handle == IntPtr.Zero || _process == null || _process.HasExited) return;
                    try
                    {
                        WriteUInt64(_crcPtrAddr, _crcRetAddr);
                        foreach (var det in _hooks.Values)
                            WriteProtected(det.Address, det.Patch);
                    }
                    catch (Exception ex) { L("CRC phase-2 (reapply) failed: " + ex.Message); }
                }
            }
            catch (Exception ex) { L("CRC tick: " + ex.Message); }
            finally { Interlocked.Exchange(ref _crcTickRunning, 0); }
        }

        private void RestoreCrcPointer()
        {
            if (!_crcActive || _crcPtrAddr == 0 || _crcOrigPtr == 0 || _handle == IntPtr.Zero) return;
            if (_process == null || _process.HasExited)
            {
                _crcActive = false;
                return;
            }
            try { WriteUInt64(_crcPtrAddr, _crcOrigPtr); }
            catch (Exception ex) { L("Failed to restore CRC ptr: " + ex.Message); }
            _crcActive = false;
        }

        // ==================== XP HOOK ====================
        public bool EnsureXpHook()
        {
            if (_xpHookInstalled) return true;
            if (!IsAttached) { L("Not attached for XP hook."); return false; }

            try { EnsureCrcBypass(); }
            catch (Exception ex) { L("CRC bypass for XP failed: " + ex.Message); return false; }

            var bytes = ReadBytes(_mainBase, _mainSize);
            if (bytes.Length == 0) { L("Failed to read module for XP hook."); return false; }

            var sigStr = "48 89 5C 24 10 48 89 74 24 18 57 48 81 EC 90 00 00 00 8B FA 48 8B F1 " +
                         "48 8B 59 58 45 33 C9 41 B8 20 00 00 00 48 8D 15 ? ? ? ? 48 8D 4C 24 38";
            var pattern = Pattern.Parse(sigStr);
            var matches = Pattern.FindAll(bytes, pattern, 16);
            if (matches.Count != 1)
            {
                L("XP: refusing hook — expected 1 AddTotalXP match, found " + matches.Count);
                return false;
            }

            var hookAddr = _mainBase + (ulong)matches[0];
            _xpAddFunction = hookAddr;
            L("XP: AddTotalXP at " + Util.Hex(hookAddr));

            var caveSize = 0x20;
            var storageOff = 0x18;
            var caveAddr = AllocateNear(hookAddr, caveSize);

            var cave = new byte[caveSize];
            cave[0] = 0x48; cave[1] = 0x89; cave[2] = 0x0D;   // mov [rip+disp32], rcx
            BitConverter.GetBytes(storageOff - 7).CopyTo(cave, 3);
            cave[7] = 0x48; cave[8] = 0x89; cave[9] = 0x5C; cave[10] = 0x24; cave[11] = 0x10; // mov [rsp+0x10], rbx

            var jmpBack = RelJump(caveAddr + 12, hookAddr + 5);
            Buffer.BlockCopy(jmpBack, 0, cave, 12, 5);
            WriteBytes(caveAddr, cave);
            _xpOwnerStorage = caveAddr + (ulong)storageOff;

            var hookPatch = RelJump(hookAddr, caveAddr, 5);
            var original = ReadBytes(hookAddr, 5);
            WriteProtected(hookAddr, hookPatch);

            lock (_lock) _hooks["XpCapture"] = new Detour
            {
                Name = "XpCapture",
                Address = hookAddr,
                DetourAddress = caveAddr,
                Size = caveSize,
                ToggleOffset = -1,
                Original = original,
                Patch = hookPatch,
            };

            _xpHookInstalled = true;
            L("XP hook installed. cave=" + Util.Hex(caveAddr) + " storage=" + Util.Hex(_xpOwnerStorage));
            return true;
        }

        public ulong? GetCapturedXpOwner()
        {
            if (_xpOwnerStorage == 0) return null;
            var p = ReadUInt64(_xpOwnerStorage);
            return p == 0 ? (ulong?)null : p;
        }

        public bool GrantXp(uint amount)
        {
            var handle = _handle;
            if (handle == IntPtr.Zero || _mainBase == 0) { L("Not attached."); return false; }
            if (_xpAddFunction == 0) { L("XP system not located in this build."); return false; }

            ulong? ownerNullable = GetCapturedXpOwner();
            if (ownerNullable == null)
            {
                L("XP owner not captured yet. Earn some XP in-game first, then try again.");
                return false;
            }
            var owner = ownerNullable.Value;

            var fn = _xpAddFunction;
            var codeMem = Native.VirtualAllocEx(handle, IntPtr.Zero, (UIntPtr)4096,
                Native.MEM_COMMIT | Native.MEM_RESERVE, Native.PAGE_EXECUTE_READWRITE);
            if (codeMem == IntPtr.Zero) { L("VirtualAllocEx failed."); return false; }

            try
            {
                var code = BuildXpShellcode(owner, amount, fn);
                WriteBytes((ulong)codeMem.ToInt64(), code);

                uint tid;
                var thread = Native.CreateRemoteThread(handle, IntPtr.Zero, 0, codeMem, IntPtr.Zero, 0, out tid);
                if (thread == IntPtr.Zero) { L("CreateRemoteThread failed."); return false; }
                Native.WaitForSingleObject(thread, 5000);
                uint exitCode;
                Native.GetExitCodeThread(thread, out exitCode);
                Native.CloseHandle(thread);

                L("XP: AddTotalXP(" + Util.Hex(owner) + ", +" + amount + ") called. exit=0x" + exitCode.ToString("X"));
                return true;
            }
            finally
            {
                Native.VirtualFreeEx(handle, codeMem, UIntPtr.Zero, Native.MEM_RELEASE);
            }
        }

        private static byte[] BuildXpShellcode(ulong owner, uint amount, ulong fn)
        {
            var code = new List<byte>();
            code.Add(0x48); code.Add(0xB9); code.AddRange(BitConverter.GetBytes(owner));
            code.Add(0xBA); code.AddRange(BitConverter.GetBytes(amount));
            code.Add(0x48); code.Add(0xB8); code.AddRange(BitConverter.GetBytes(fn));
            code.Add(0xFF); code.Add(0xE0);
            return code.ToArray();
        }

        // ==================== MEMORY ALLOCATION HELPERS ====================
        private static byte[] RelJump(ulong from, ulong to, int length)
        {
            if (length < 5) throw new InvalidOperationException("Jump length < 5.");
            var diff = (long)(to - (from + 5));
            if (diff < int.MinValue || diff > int.MaxValue)
                throw new InvalidOperationException("Jump target out of int32 range.");
            var arr = new byte[length];
            arr[0] = 0xE9;
            Buffer.BlockCopy(BitConverter.GetBytes((int)diff), 0, arr, 1, 4);
            for (var i = 5; i < arr.Length; i++) arr[i] = 0x90;
            return arr;
        }

        private static byte[] RelJump(ulong from, ulong to) { return RelJump(from, to, 5); }

        private static bool RelJumpFits(ulong from, ulong to)
        {
            var d = (long)(to - (from + 5));
            return d >= int.MinValue && d <= int.MaxValue;
        }

        private ulong AllocateNear(ulong target, int size)
        {
            var page = target & 0xFFFFFFFFFFFF0000UL;
            for (ulong step = 0; step <= 0x70000000UL; step += 0x10000UL)
            {
                if (page > step)
                {
                    var r = TryAlloc(page - step, size, target);
                    if (r != 0) return r;
                }
                var up = page + step;
                if (up < 0x00007FFFFFFE0000UL)
                {
                    var r = TryAlloc(up, size, target);
                    if (r != 0) return r;
                }
            }
            throw new InvalidOperationException("No free memory found near " + Util.Hex(target));
        }

        private ulong TryAlloc(ulong address, int size, ulong target)
        {
            if (address == 0) return 0;
            var p = Native.VirtualAllocEx(_handle, new IntPtr((long)address),
                (UIntPtr)(ulong)Math.Max(size, 4096),
                Native.MEM_COMMIT | Native.MEM_RESERVE, Native.PAGE_EXECUTE_READWRITE);
            if (p == IntPtr.Zero) return 0;
            var got = (ulong)p.ToInt64();
            if (RelJumpFits(target, got) && RelJumpFits(got, target)) return got;
            Native.VirtualFreeEx(_handle, p, UIntPtr.Zero, Native.MEM_RELEASE);
            return 0;
        }

        private static bool StartsWith(byte[] data, byte[] pattern)
        {
            if (data.Length < pattern.Length) return false;
            for (var i = 0; i < pattern.Length; i++)
                if (data[i] != pattern[i]) return false;
            return true;
        }

        private static string Fmt(byte[] b)
        {
            var sb = new StringBuilder();
            for (var i = 0; i < b.Length; i++)
            {
                if (i > 0) sb.Append(' ');
                sb.Append(b[i].ToString("X2"));
            }
            return sb.ToString();
        }
    }

    // ========================================================================
    //  SqlExecutor — executes SQL inside game memory via CreateRemoteThread
    //  (Ported from FH6Mod.Cheats.Sql.SqlExecutor)
    // ========================================================================
    internal class SqlExecutor
    {
        private static readonly string[] DbSigs = new string[]
        {
            "48 8B 0D ? ? ? ? 48 8B 01 4C 8D 45 ? 48 8D 55 ? FF 50 48 90 48 8B 4D ? 48 85 C9",
            "0F 84 ? ? ? ? 48 8B 35 ? ? ? ? 48 85 F6 74",
            "0F 85 ? ? ? ? 48 8B 35 ? ? ? ? 48 85 F6 74",
            "48 8B 35 ? ? ? ? 48 85 F6 74",
            "48 8B 35 ? ? ? ? 48 85 F6 0F 84",
            "48 8B 35 ? ? ? ? 48 85 F6 0F 85",
        };

        private readonly Engine _engine;
        private bool _valid;
        private ulong _dbObject;
        private ulong _queryFn;

        public SqlExecutor(Engine engine) { _engine = engine; }

        public void Reset()
        {
            _valid = false;
            _dbObject = 0;
            _queryFn = 0;
        }

        public bool TryResolve()
        {
            if (_valid) return true;
            if (!_engine.IsAttached) return false;

            var bytes = _engine.ReadBytes(_engine.MainBase, _engine.MainSize);
            if (bytes.Length == 0) return false;

            foreach (var sig in DbSigs)
            {
                foreach (var off in Pattern.FindAll(bytes, Pattern.Parse(sig), 32))
                {
                    if (TryBuildCandidate(bytes, _engine.MainBase, off))
                    {
                        _engine.L("SQL DB resolved (" + sig.Substring(0, Math.Min(30, sig.Length)) + "...): " +
                                  "db=" + Util.Hex(_dbObject) + " fn=" + Util.Hex(_queryFn));
                        return true;
                    }
                }
            }
            _engine.L("SQL: no CDatabase signature matched this build.");
            return false;
        }

        private bool TryBuildCandidate(byte[] bytes, ulong moduleBase, int matchOffset)
        {
            for (var i = 0; i < 24 && matchOffset + i + 7 < bytes.Length; i++)
            {
                if (bytes[matchOffset + i] != 0x48 ||
                    bytes[matchOffset + i + 1] != 0x8B ||
                    (bytes[matchOffset + i + 2] != 0x35 && bytes[matchOffset + i + 2] != 0x0D))
                    continue;

                var disp = BitConverter.ToInt32(bytes, matchOffset + i + 3);
                var nextInstr = (long)moduleBase + matchOffset + i + 7;
                var pointerAddr = (ulong)(nextInstr + disp);

                var dbObject = _engine.ReadUInt64(pointerAddr);
                if (dbObject == 0) continue;

                var vtable = _engine.ReadUInt64(dbObject);
                if (vtable == 0) continue;

                // vtable[9] = vtable + 72 = ExecuteQuery
                var queryFn = _engine.ReadUInt64(vtable + 72);
                if (queryFn == 0 || !_engine.IsExecutableAddr(queryFn)) continue;

                _dbObject = dbObject;
                _queryFn = queryFn;
                _valid = true;
                return true;
            }
            return false;
        }

        public bool Execute(string sql)
        {
            if (!TryResolve()) return false;
            try
            {
                ExecuteOnCandidate(sql);
                _engine.L("SQL OK: " + Truncate(sql, 90));
                return true;
            }
            catch (Exception ex)
            {
                _engine.L("SQL FAILED: " + ex.Message + "  :: " + Truncate(sql, 60));
                return false;
            }
        }

        private ulong ExecuteOnCandidate(string sql)
        {
            var sqlBytes = Encoding.ASCII.GetBytes(sql + "\0");
            var handle = _engine.Handle;

            var sqlMem = Native.VirtualAllocEx(handle, IntPtr.Zero, (UIntPtr)(ulong)Math.Max(4096, sqlBytes.Length),
                Native.MEM_COMMIT | Native.MEM_RESERVE, Native.PAGE_READWRITE);
            var resultMem = Native.VirtualAllocEx(handle, IntPtr.Zero, (UIntPtr)8u,
                Native.MEM_COMMIT | Native.MEM_RESERVE, Native.PAGE_READWRITE);
            var codeMem = Native.VirtualAllocEx(handle, IntPtr.Zero, (UIntPtr)4096u,
                Native.MEM_COMMIT | Native.MEM_RESERVE, Native.PAGE_EXECUTE_READWRITE);

            if (sqlMem == IntPtr.Zero || resultMem == IntPtr.Zero || codeMem == IntPtr.Zero)
                throw new InvalidOperationException("VirtualAllocEx failed for SQL.");

            try
            {
                _engine.WriteBytes((ulong)sqlMem.ToInt64(), sqlBytes);
                _engine.WriteBytes((ulong)resultMem.ToInt64(), new byte[8]);

                var shellcode = BuildQueryShellcode((ulong)resultMem.ToInt64(), (ulong)sqlMem.ToInt64(), _queryFn);
                _engine.WriteBytes((ulong)codeMem.ToInt64(), shellcode);

                uint tid;
                var thread = Native.CreateRemoteThread(handle, IntPtr.Zero, 0u, codeMem,
                    new IntPtr((long)_dbObject), 0u, out tid);
                if (thread == IntPtr.Zero) throw new InvalidOperationException("CreateRemoteThread failed.");

                var wait = Native.WaitForSingleObject(thread, 15000u);
                uint exit;
                Native.GetExitCodeThread(thread, out exit);
                Native.CloseHandle(thread);

                if (wait == 258) throw new InvalidOperationException("SQL thread timed out (15s).");

                return _engine.ReadUInt64((ulong)resultMem.ToInt64());
            }
            finally
            {
                Native.VirtualFreeEx(handle, codeMem, UIntPtr.Zero, Native.MEM_RELEASE);
                Native.VirtualFreeEx(handle, sqlMem, UIntPtr.Zero, Native.MEM_RELEASE);
                Native.VirtualFreeEx(handle, resultMem, UIntPtr.Zero, Native.MEM_RELEASE);
            }
        }

        private static byte[] BuildQueryShellcode(ulong resultPtr, ulong sqlPtr, ulong fnPtr)
        {
            var code = new byte[]
            {
                0x48, 0xBA, 0,0,0,0,0,0,0,0,      // mov rdx, imm64
                0x49, 0xB8, 0,0,0,0,0,0,0,0,      // mov r8,  imm64
                0xFF, 0x25, 0,0,0,0,              // jmp [rip+0]
                0,0,0,0,0,0,0,0,                  // dq fnPtr
            };
            Buffer.BlockCopy(BitConverter.GetBytes(resultPtr), 0, code, 2, 8);
            Buffer.BlockCopy(BitConverter.GetBytes(sqlPtr), 0, code, 12, 8);
            Buffer.BlockCopy(BitConverter.GetBytes(fnPtr), 0, code, code.Length - 8, 8);
            return code;
        }

        private static string Truncate(string s, int max)
        {
            return s.Length <= max ? s : s.Substring(0, max) + "...";
        }
    }

    // ========================================================================
    //  SQL Feature Catalog
    //  Ported from FH6Mod.Cheats.Sql.SqlFeatureCatalog
    // ========================================================================
    internal static class SqlFeatureCatalog
    {
        public static readonly string[] FreeUpgradeTables = new string[]
        {
            "List_UpgradeAntiSwayFront", "List_UpgradeAntiSwayRear", "List_UpgradeBrakes",
            "List_UpgradeCarBodyChassisStiffness", "List_UpgradeCarBody",
            "List_UpgradeCarBodyTireAspectRatioFront", "List_UpgradeCarBodyTireAspectRatioRear",
            "List_UpgradeCarBodyTireWidthFront", "List_UpgradeCarBodyTireWidthRear",
            "List_UpgradeCarBodyTrackSpacingFront", "List_UpgradeCarBodyTrackSpacingRear",
            "List_UpgradeCarBodyWeight", "List_UpgradeDrivetrain", "List_UpgradeDrivetrainClutch",
            "List_UpgradeDrivetrainDifferential", "List_UpgradeDrivetrainDriveline",
            "List_UpgradeDrivetrainTransmission", "List_UpgradeEngine", "List_UpgradeEngineCamshaft",
            "List_UpgradeEngineCSC", "List_UpgradeEngineDisplacement", "List_UpgradeEngineDSC",
            "List_UpgradeEngineExhaust", "List_UpgradeEngineFlywheel", "List_UpgradeEngineFuelSystem",
            "List_UpgradeEngineIgnition", "List_UpgradeEngineIntake", "List_UpgradeEngineIntercooler",
            "List_UpgradeEngineManifold", "List_UpgradeEngineOilCooling",
            "List_UpgradeEnginePistonsCompression", "List_UpgradeEngineRestrictorPlate",
            "List_UpgradeEngineTurboQuad", "List_UpgradeEngineTurboSingle", "List_UpgradeEngineTurboTwin",
            "List_UpgradeEngineValves", "List_UpgradeMotor", "List_UpgradeMotorParts",
            "List_UpgradeRimSizeFront", "List_UpgradeRimSizeRear", "List_UpgradeSpringDamper",
            "List_UpgradeTireCompound",
            "List_UpgradeCarBodyFrontBumper", "List_UpgradeCarBodyHood",
            "List_UpgradeCarBodyRearBumper", "List_UpgradeCarBodySideSkirt", "List_RearWing",
        };

        public static string[] AutoshowUnlock()
        {
            return new string[]
            {
                "CREATE TABLE IF NOT EXISTS _backup_AutoshowState AS SELECT Id, NotAvailableInAutoshow, BaseCost FROM Data_Car;",
                "UPDATE Data_Car SET NotAvailableInAutoshow = 0;",
                "CREATE TABLE IF NOT EXISTS _backup_DataCarVisibleOnlyIfOwned AS SELECT Id, VisibleOnlyIfOwned FROM Data_Car;",
                "UPDATE Data_Car SET VisibleOnlyIfOwned = 0;",
            };
        }

        public static string[] InstallFlags()
        {
            return new string[]
            {
                "CREATE TABLE IF NOT EXISTS _backup_DataCarIsInstalled AS SELECT Id, IsInstalled FROM Data_Car;",
                "UPDATE Data_Car SET IsInstalled = 1 WHERE IsInstalled IS NULL OR IsInstalled <> 1;",
                "CREATE TABLE IF NOT EXISTS _backup_DataCarIsPurchased AS SELECT Id, IsPurchased FROM Data_Car;",
                "UPDATE Data_Car SET IsPurchased = 1 WHERE IsPurchased IS NULL OR IsPurchased <> 1;",
                "CREATE TABLE IF NOT EXISTS _backup_DataCarIsDrivable AS SELECT Id, IsDrivable FROM Data_Car;",
                "UPDATE Data_Car SET IsDrivable = 1 WHERE IsDrivable IS NULL OR IsDrivable <> 1;",
            };
        }

        public static string[] AddAllCars()
        {
            return new string[]
            {
                "DROP VIEW IF EXISTS Drivable_Data_Car;",
                "CREATE VIEW Drivable_Data_Car AS SELECT * FROM Data_Car;",
                "INSERT OR IGNORE INTO CarBuckets(CarId) SELECT Id FROM Data_Car WHERE Id NOT IN (SELECT CarId FROM CarBuckets);",
                "UPDATE CarBuckets SET CarBucket=0, BucketHero=0 WHERE CarBucket IS NULL;",
            };
        }

        public static string[] FreeCarPrices()
        {
            return new string[]
            {
                "CREATE TABLE IF NOT EXISTS _backup_Database_FreeCarPrices AS SELECT Id, BaseCost FROM Data_Car;",
                "UPDATE Data_Car SET BaseCost = 0;",
            };
        }

        public static string[] FreeUpgrades()
        {
            var list = new List<string>();
            foreach (var t in FreeUpgradeTables)
            {
                var bk = "_backup_FreeUpgrades_" + t;
                list.Add("CREATE TABLE IF NOT EXISTS [" + bk + "] AS SELECT rowid AS _rid, price FROM [" + t + "];");
                list.Add("UPDATE [" + t + "] SET price=0;");
            }
            return list.ToArray();
        }

        public static string[] RevertFreeUpgrades()
        {
            var list = new List<string>();
            foreach (var t in FreeUpgradeTables)
            {
                var bk = "_backup_FreeUpgrades_" + t;
                list.Add("UPDATE [" + t + "] SET price = (SELECT price FROM [" + bk + "] WHERE [" + bk + "]._rid = [" + t + "].rowid) WHERE EXISTS (SELECT 1 FROM [" + bk + "] WHERE [" + bk + "]._rid = [" + t + "].rowid);");
            }
            return list.ToArray();
        }

        public static string[] FreeWheels()
        {
            return new string[]
            {
                "CREATE TABLE IF NOT EXISTS _backup_FreeWheels AS SELECT Id, price FROM List_Wheels;",
                "UPDATE List_Wheels SET price=1;",
            };
        }

        public static string[] UnlockUpgradePresets()
        {
            return new string[]
            {
                "CREATE TABLE IF NOT EXISTS _backup_UpgradePresets AS SELECT Id, Purchasable FROM UpgradePresetPackages;",
                "UPDATE UpgradePresetPackages SET Purchasable=1 WHERE Purchasable=0;",
            };
        }

        // ---- Physics ----
        public static string[] DriftScoreScalar()
        {
            return new string[]
            {
                "CREATE TABLE IF NOT EXISTS _backup_DriftScoreScalar AS SELECT rowid, DriftScoreScalar FROM Tracks;",
                "UPDATE Tracks SET DriftScoreScalar = 10.0;",
            };
        }

        public static string[] MaxTraction()
        {
            return new string[]
            {
                "CREATE TABLE IF NOT EXISTS _backup_MaxTraction_Car AS SELECT Id, Traction_Road FROM Data_Car;",
                "UPDATE Data_Car SET Traction_Road = COALESCE(Traction_Road, 1.0) * 3.0;",
                "CREATE TABLE IF NOT EXISTS _backup_MaxTraction_Tire AS SELECT rowid, WetFrictionModFrictionScale, WetOffroadFrictionScale FROM List_TireCompound;",
                "UPDATE List_TireCompound SET WetFrictionModFrictionScale = COALESCE(WetFrictionModFrictionScale, 1.0) * 1.5, " +
                    "WetOffroadFrictionScale = COALESCE(WetOffroadFrictionScale, 1.0) * 1.5;",
            };
        }

        public static string[] TorqueScale()
        {
            return new string[]
            {
                "CREATE TABLE IF NOT EXISTS _backup_TorqueScale AS SELECT Id, GameTorqueScale FROM Data_Car;",
                "UPDATE Data_Car SET GameTorqueScale = 2.0;",
            };
        }

        public static string[] DragScale()
        {
            return new string[]
            {
                "CREATE TABLE IF NOT EXISTS _backup_DragScale AS SELECT Id, GameDragScale FROM Data_Car;",
                "UPDATE Data_Car SET GameDragScale = 0.5;",
            };
        }

        // ---- Revert ----
        public static string[] RevertAutoshowUnlock()
        {
            return new string[]
            {
                "UPDATE Data_Car SET NotAvailableInAutoshow = (SELECT NotAvailableInAutoshow FROM _backup_AutoshowState WHERE _backup_AutoshowState.Id = Data_Car.Id) WHERE EXISTS (SELECT 1 FROM _backup_AutoshowState WHERE _backup_AutoshowState.Id = Data_Car.Id);",
                "UPDATE Data_Car SET VisibleOnlyIfOwned = (SELECT VisibleOnlyIfOwned FROM _backup_DataCarVisibleOnlyIfOwned WHERE _backup_DataCarVisibleOnlyIfOwned.Id = Data_Car.Id) WHERE EXISTS (SELECT 1 FROM _backup_DataCarVisibleOnlyIfOwned WHERE _backup_DataCarVisibleOnlyIfOwned.Id = Data_Car.Id);",
            };
        }

        public static string[] RevertInstallFlags()
        {
            return new string[]
            {
                "UPDATE Data_Car SET IsInstalled = (SELECT IsInstalled FROM _backup_DataCarIsInstalled WHERE _backup_DataCarIsInstalled.Id = Data_Car.Id) WHERE EXISTS (SELECT 1 FROM _backup_DataCarIsInstalled WHERE _backup_DataCarIsInstalled.Id = Data_Car.Id);",
                "UPDATE Data_Car SET IsPurchased = (SELECT IsPurchased FROM _backup_DataCarIsPurchased WHERE _backup_DataCarIsPurchased.Id = Data_Car.Id) WHERE EXISTS (SELECT 1 FROM _backup_DataCarIsPurchased WHERE _backup_DataCarIsPurchased.Id = Data_Car.Id);",
                "UPDATE Data_Car SET IsDrivable = (SELECT IsDrivable FROM _backup_DataCarIsDrivable WHERE _backup_DataCarIsDrivable.Id = Data_Car.Id) WHERE EXISTS (SELECT 1 FROM _backup_DataCarIsDrivable WHERE _backup_DataCarIsDrivable.Id = Data_Car.Id);",
            };
        }

        public static string[] RevertFreeCarPrices()
        {
            return new string[]
            {
                "UPDATE Data_Car SET BaseCost = (SELECT BaseCost FROM _backup_Database_FreeCarPrices WHERE _backup_Database_FreeCarPrices.Id = Data_Car.Id) WHERE EXISTS (SELECT 1 FROM _backup_Database_FreeCarPrices WHERE _backup_Database_FreeCarPrices.Id = Data_Car.Id);",
            };
        }

        public static string[] RevertFreeWheels()
        {
            return new string[]
            {
                "UPDATE List_Wheels SET price = (SELECT price FROM _backup_FreeWheels WHERE _backup_FreeWheels.Id = List_Wheels.Id) WHERE EXISTS (SELECT 1 FROM _backup_FreeWheels WHERE _backup_FreeWheels.Id = List_Wheels.Id);",
            };
        }

        public static string[] RevertUpgradePresets()
        {
            return new string[]
            {
                "UPDATE UpgradePresetPackages SET Purchasable = (SELECT Purchasable FROM _backup_UpgradePresets WHERE _backup_UpgradePresets.Id = UpgradePresetPackages.Id) WHERE EXISTS (SELECT 1 FROM _backup_UpgradePresets WHERE _backup_UpgradePresets.Id = UpgradePresetPackages.Id);",
            };
        }

        public static string[] RevertDriftScoreScalar()
        {
            return new string[]
            {
                "UPDATE Tracks SET DriftScoreScalar = (SELECT DriftScoreScalar FROM _backup_DriftScoreScalar WHERE _backup_DriftScoreScalar.rowid = Tracks.rowid) WHERE EXISTS (SELECT 1 FROM _backup_DriftScoreScalar WHERE _backup_DriftScoreScalar.rowid = Tracks.rowid);",
            };
        }

        public static string[] RevertMaxTraction()
        {
            return new string[]
            {
                "UPDATE Data_Car SET Traction_Road = (SELECT Traction_Road FROM _backup_MaxTraction_Car WHERE _backup_MaxTraction_Car.Id = Data_Car.Id) WHERE EXISTS (SELECT 1 FROM _backup_MaxTraction_Car WHERE _backup_MaxTraction_Car.Id = Data_Car.Id);",
                "UPDATE List_TireCompound SET WetFrictionModFrictionScale = (SELECT WetFrictionModFrictionScale FROM _backup_MaxTraction_Tire WHERE _backup_MaxTraction_Tire.rowid = List_TireCompound.rowid), " +
                    "WetOffroadFrictionScale = (SELECT WetOffroadFrictionScale FROM _backup_MaxTraction_Tire WHERE _backup_MaxTraction_Tire.rowid = List_TireCompound.rowid) " +
                    "WHERE EXISTS (SELECT 1 FROM _backup_MaxTraction_Tire WHERE _backup_MaxTraction_Tire.rowid = List_TireCompound.rowid);",
            };
        }

        public static string[] RevertTorqueScale()
        {
            return new string[]
            {
                "UPDATE Data_Car SET GameTorqueScale = (SELECT GameTorqueScale FROM _backup_TorqueScale WHERE _backup_TorqueScale.Id = Data_Car.Id) WHERE EXISTS (SELECT 1 FROM _backup_TorqueScale WHERE _backup_TorqueScale.Id = Data_Car.Id);",
            };
        }

        public static string[] RevertDragScale()
        {
            return new string[]
            {
                "UPDATE Data_Car SET GameDragScale = (SELECT GameDragScale FROM _backup_DragScale WHERE _backup_DragScale.Id = Data_Car.Id) WHERE EXISTS (SELECT 1 FROM _backup_DragScale WHERE _backup_DragScale.Id = Data_Car.Id);",
            };
        }
    }

    // ========================================================================
    //  Cheat State
    // ========================================================================
    internal class CheatState
    {
        public HookDesc Desc;
        public string HotkeyLabel;
        public bool Enabled;
        public int Value;
        public int MinValue;
        public int MaxValue;
        public Button ToggleBtn;
        public NumericUpDown ValueInput;

        public CheatState(HookDesc d, string hotkey, int value, int min, int max)
        {
            Desc = d;
            HotkeyLabel = hotkey;
            Value = value;
            MinValue = min;
            MaxValue = max;
        }
    }

    // ========================================================================
    //  Main GUI Form
    // ========================================================================
    internal class TrainerForm : Form
    {
        private readonly Engine _engine;
        private readonly SqlExecutor _sql;
        private readonly List<CheatState> _cheatList = new List<CheatState>();

        private volatile bool _quit;
        private int? _lastAttemptedPid;
        private int? _fh6Pid;

        private bool _anySqlApplied;
        private bool _physicsOn;

        // UI Controls
        private Label _statusBadge;
        private Label _adminBadge;
        private Button _physicsBtn;
        private NumericUpDown _xpInput;
        private TextBox _logBox;

        // Palette
        private static readonly Color BgDark = Color.FromArgb(20, 22, 31);
        private static readonly Color CardBg = Color.FromArgb(29, 32, 44);
        private static readonly Color BorderCol = Color.FromArgb(52, 57, 78);
        private static readonly Color TextMain = Color.FromArgb(240, 243, 250);
        private static readonly Color TextMuted = Color.FromArgb(154, 162, 186);
        private static readonly Color AccentPink = Color.FromArgb(232, 45, 102);
        private static readonly Color AccentGreen = Color.FromArgb(34, 168, 96);
        private static readonly Color AccentAmber = Color.FromArgb(217, 148, 22);
        private static readonly Color BtnNeutral = Color.FromArgb(46, 51, 70);

        public TrainerForm()
        {
            _engine = new Engine();
            _engine.OnLog = Log;
            _sql = new SqlExecutor(_engine);

            _cheatList.Add(new CheatState(Features.Credits(), "F1", 999999999, 0, 999999999));
            _cheatList.Add(new CheatState(Features.Wheelspins(), "F2", 999, 0, 999999));
            _cheatList.Add(new CheatState(Features.SuperWheelspins(), "F3", 999, 0, 999999));
            _cheatList.Add(new CheatState(Features.SkillPoints(), "F4", 999, 0, 999999));
            _cheatList.Add(new CheatState(Features.NoSkillBreak(), "F9", 0, 0, 1));
            _cheatList.Add(new CheatState(Features.DriftScoreMultiplier(), "F10", 10, 1, 1000));
            _cheatList.Add(new CheatState(Features.SellFactor(), "F11", 10, 1, 1000));
            _cheatList.Add(new CheatState(Features.FreezeAI(), "F12", 0, 0, 1));

            BuildUi();
            Log("FH6 Offline Trainer ready. Launch Forza Horizon 6 to attach automatically.");

            var tWatch = new Thread(AttachmentLoop) { IsBackground = true };
            var tKeys = new Thread(HotkeyLoop) { IsBackground = true };
            tWatch.Start();
            tKeys.Start();
        }

        private void BuildUi()
        {
            Text = "FH6 Offline Trainer v2.0";
            Size = new Size(880, 680);
            MinimumSize = new Size(820, 620);
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = BgDark;
            ForeColor = TextMain;
            Font = new Font("Segoe UI", 9.5f);
            try { Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch { }

            // ---- Header ----
            var header = new Panel
            {
                Dock = DockStyle.Top,
                Height = 68,
                BackColor = CardBg,
                Padding = new Padding(16, 10, 16, 10),
            };
            var titleLbl = new Label
            {
                Text = "FH6 OFFLINE TRAINER",
                Font = new Font("Segoe UI", 14f, FontStyle.Bold),
                ForeColor = TextMain,
                AutoSize = true,
                Location = new Point(16, 10),
            };
            var subLbl = new Label
            {
                Text = "Forza Horizon 6 — Single-Player / Offline Use Only",
                Font = new Font("Segoe UI", 9f),
                ForeColor = TextMuted,
                AutoSize = true,
                Location = new Point(18, 38),
            };

            _statusBadge = new Label
            {
                Text = "WAITING FOR GAME",
                Font = new Font("Segoe UI", 9f, FontStyle.Bold),
                ForeColor = Color.White,
                BackColor = AccentAmber,
                TextAlign = ContentAlignment.MiddleCenter,
                Size = new Size(210, 28),
                Location = new Point(635, 19),
                Anchor = AnchorStyles.Top | AnchorStyles.Right,
            };

            _adminBadge = new Label
            {
                Text = IsAdministrator() ? "ADMIN" : "NOT ADMIN",
                Font = new Font("Segoe UI", 8.5f, FontStyle.Bold),
                ForeColor = Color.White,
                BackColor = IsAdministrator() ? AccentGreen : AccentPink,
                TextAlign = ContentAlignment.MiddleCenter,
                Size = new Size(92, 28),
                Location = new Point(535, 19),
                Anchor = AnchorStyles.Top | AnchorStyles.Right,
            };

            header.Controls.Add(titleLbl);
            header.Controls.Add(subLbl);
            header.Controls.Add(_adminBadge);
            header.Controls.Add(_statusBadge);

            // ---- Main Split Content ----
            var body = new TableLayoutPanel
            {
                Dock = DockStyle.Fill,
                ColumnCount = 2,
                RowCount = 1,
                Padding = new Padding(12),
                BackColor = BgDark,
            };
            body.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 54f));
            body.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 46f));

            // Left Card: Memory Hooks
            var hooksCard = CreateCard("MEMORY HOOKS (ON / OFF)");
            var hooksList = new Panel
            {
                Dock = DockStyle.Fill,
                AutoScroll = true,
                Padding = new Padding(4),
            };

            int y = 4;
            for (int i = 0; i < _cheatList.Count; i++)
            {
                var st = _cheatList[i];
                var row = new Panel
                {
                    Location = new Point(4, y),
                    Size = new Size(410, 38),
                    BackColor = Color.FromArgb(36, 40, 56),
                    Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
                };

                var hkLbl = new Label
                {
                    Text = st.HotkeyLabel,
                    Font = new Font("Consolas", 9f, FontStyle.Bold),
                    ForeColor = TextMuted,
                    BackColor = BgDark,
                    TextAlign = ContentAlignment.MiddleCenter,
                    Size = new Size(40, 24),
                    Location = new Point(8, 7),
                };

                var nameText = st.Desc.Name + (st.Desc.Experimental ? " (Exp)" : "");
                var nameLbl = new Label
                {
                    Text = nameText,
                    ForeColor = TextMain,
                    Font = new Font("Segoe UI", 9.5f),
                    TextAlign = ContentAlignment.MiddleLeft,
                    Size = new Size(165, 24),
                    Location = new Point(56, 7),
                };

                if (st.Desc.ValueOffset >= 0)
                {
                    var num = new NumericUpDown
                    {
                        Minimum = st.MinValue,
                        Maximum = st.MaxValue,
                        Value = st.Value,
                        BackColor = BgDark,
                        ForeColor = TextMain,
                        BorderStyle = BorderStyle.FixedSingle,
                        Size = new Size(92, 24),
                        Location = new Point(226, 7),
                        Anchor = AnchorStyles.Top | AnchorStyles.Right,
                    };
                    var captured = st;
                    num.ValueChanged += delegate
                    {
                        captured.Value = (int)num.Value;
                        if (captured.Enabled && _engine.IsAttached)
                            _engine.ApplyProfile(captured.Desc, captured.Value, true);
                    };
                    st.ValueInput = num;
                    row.Controls.Add(num);
                }

                var btn = new Button
                {
                    Text = "OFF",
                    FlatStyle = FlatStyle.Flat,
                    BackColor = BtnNeutral,
                    ForeColor = TextMain,
                    Font = new Font("Segoe UI", 8.5f, FontStyle.Bold),
                    Size = new Size(76, 26),
                    Location = new Point(326, 6),
                    Anchor = AnchorStyles.Top | AnchorStyles.Right,
                    Cursor = Cursors.Hand,
                };
                btn.FlatAppearance.BorderColor = BorderCol;
                var idx = i;
                btn.Click += delegate { ToggleProfileCheat(idx); };
                st.ToggleBtn = btn;

                row.Controls.Add(hkLbl);
                row.Controls.Add(nameLbl);
                row.Controls.Add(btn);
                hooksList.Controls.Add(row);
                y += 44;
            }
            hooksCard.Controls.Add(hooksList);
            hooksList.BringToFront();

            // Right Card: XP & Database Actions
            var actionsCard = CreateCard("XP & DATABASE ACTIONS (SQL)");
            var actionsPanel = new Panel
            {
                Dock = DockStyle.Fill,
                AutoScroll = true,
                Padding = new Padding(8),
            };

            // XP Row
            var xpLbl = new Label
            {
                Text = "Grant XP (earn XP in-game once first to capture owner):",
                ForeColor = TextMuted,
                Font = new Font("Segoe UI", 8.5f),
                AutoSize = true,
                Location = new Point(8, 6),
            };
            _xpInput = new NumericUpDown
            {
                Minimum = 1,
                Maximum = 100000000,
                Value = 1000000,
                BackColor = BgDark,
                ForeColor = TextMain,
                BorderStyle = BorderStyle.FixedSingle,
                Size = new Size(130, 26),
                Location = new Point(8, 28),
            };
            var xpBtn = MakeActionButton("Grant XP (F5)", AccentPink, 146, 26, 210, 30);
            xpBtn.Click += delegate { GrantXp(); };

            var unlockBtn = MakeActionButton("Unlock All Cars & Free Prices (F6)", BtnNeutral, 8, 70, 348, 34);
            unlockBtn.Click += delegate { UnlockEverything(); };

            var autoshowBtn = MakeActionButton("Autoshow Visibility Unlock (HOME)", BtnNeutral, 8, 112, 348, 34);
            autoshowBtn.Click += delegate { AutoshowUnlock(); };

            var freeUpgBtn = MakeActionButton("Free Upgrades — All 47 Tables (F7)", BtnNeutral, 8, 154, 348, 34);
            freeUpgBtn.Click += delegate { FreeUpgrades(); };

            _physicsBtn = MakeActionButton("Physics Boost (F8): OFF  [Torque x2 / Drag x0.5 / Grip x3]", BtnNeutral, 8, 196, 348, 36);
            _physicsBtn.Click += delegate { TogglePhysics(); };

            var physWarn = new Label
            {
                Text = "Note: Revert SQL (END) or exit cleanly (DEL) before closing the game.",
                ForeColor = AccentAmber,
                Font = new Font("Segoe UI", 8.2f),
                AutoSize = true,
                Location = new Point(8, 238),
            };

            var revertBtn = MakeActionButton("Revert All SQL Edits (END)", Color.FromArgb(66, 74, 98), 8, 264, 170, 34);
            revertBtn.Click += delegate { RestoreAll(); };

            var exitBtn = MakeActionButton("Exit & Restore (DEL)", Color.FromArgb(145, 42, 56), 186, 264, 170, 34);
            exitBtn.Click += delegate { Close(); };

            actionsPanel.Controls.Add(xpLbl);
            actionsPanel.Controls.Add(_xpInput);
            actionsPanel.Controls.Add(xpBtn);
            actionsPanel.Controls.Add(unlockBtn);
            actionsPanel.Controls.Add(autoshowBtn);
            actionsPanel.Controls.Add(freeUpgBtn);
            actionsPanel.Controls.Add(_physicsBtn);
            actionsPanel.Controls.Add(physWarn);
            actionsPanel.Controls.Add(revertBtn);
            actionsPanel.Controls.Add(exitBtn);

            actionsCard.Controls.Add(actionsPanel);
            actionsPanel.BringToFront();

            body.Controls.Add(hooksCard, 0, 0);
            body.Controls.Add(actionsCard, 1, 0);

            // ---- Bottom Log Panel ----
            var logCard = new Panel
            {
                Dock = DockStyle.Bottom,
                Height = 165,
                BackColor = CardBg,
                Padding = new Padding(12, 6, 12, 10),
            };
            var logHeader = new Panel { Dock = DockStyle.Top, Height = 24 };
            var logLbl = new Label
            {
                Text = "ACTIVITY LOG (Hotkeys work while Forza Horizon 6 is focused)",
                ForeColor = TextMuted,
                Font = new Font("Segoe UI", 8.5f, FontStyle.Bold),
                Dock = DockStyle.Left,
                AutoSize = true,
            };
            var clearBtn = new Button
            {
                Text = "Clear",
                FlatStyle = FlatStyle.Flat,
                BackColor = BtnNeutral,
                ForeColor = TextMuted,
                Font = new Font("Segoe UI", 8f),
                Size = new Size(60, 22),
                Dock = DockStyle.Right,
                Cursor = Cursors.Hand,
            };
            clearBtn.FlatAppearance.BorderColor = BorderCol;
            clearBtn.Click += delegate { _logBox.Clear(); };
            logHeader.Controls.Add(logLbl);
            logHeader.Controls.Add(clearBtn);

            _logBox = new TextBox
            {
                Dock = DockStyle.Fill,
                Multiline = true,
                ReadOnly = true,
                ScrollBars = ScrollBars.Vertical,
                BackColor = BgDark,
                ForeColor = Color.FromArgb(205, 214, 232),
                BorderStyle = BorderStyle.FixedSingle,
                Font = new Font("Consolas", 9f),
            };

            logCard.Controls.Add(_logBox);
            logCard.Controls.Add(logHeader);

            Controls.Add(body);
            Controls.Add(logCard);
            Controls.Add(header);
        }

        private Panel CreateCard(string title)
        {
            var card = new Panel
            {
                Dock = DockStyle.Fill,
                BackColor = CardBg,
                Padding = new Padding(10),
                Margin = new Padding(6),
            };
            var lbl = new Label
            {
                Text = title,
                Dock = DockStyle.Top,
                Height = 26,
                ForeColor = TextMuted,
                Font = new Font("Segoe UI", 8.5f, FontStyle.Bold),
            };
            card.Controls.Add(lbl);
            return card;
        }

        private Button MakeActionButton(string text, Color bg, int x, int y, int w, int h)
        {
            var b = new Button
            {
                Text = text,
                FlatStyle = FlatStyle.Flat,
                BackColor = bg,
                ForeColor = TextMain,
                Font = new Font("Segoe UI", 9f, FontStyle.Bold),
                Location = new Point(x, y),
                Size = new Size(w, h),
                Cursor = Cursors.Hand,
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
            };
            b.FlatAppearance.BorderColor = BorderCol;
            return b;
        }

        private void Log(string msg)
        {
            var line = "[" + DateTime.Now.ToString("HH:mm:ss") + "] " + msg + Environment.NewLine;
            if (IsDisposed || !IsHandleCreated) return;
            try
            {
                BeginInvoke((MethodInvoker)delegate
                {
                    if (!_logBox.IsDisposed)
                        _logBox.AppendText(line);
                });
            }
            catch { }
        }

        private void SetStatus(string text, Color bg)
        {
            if (IsDisposed || !IsHandleCreated) return;
            try
            {
                BeginInvoke((MethodInvoker)delegate
                {
                    _statusBadge.Text = text;
                    _statusBadge.BackColor = bg;
                });
            }
            catch { }
        }

        private void RefreshHookButtons()
        {
            if (IsDisposed || !IsHandleCreated) return;
            try
            {
                BeginInvoke((MethodInvoker)delegate
                {
                    foreach (var st in _cheatList)
                    {
                        if (st.ToggleBtn == null) continue;
                        st.ToggleBtn.Text = st.Enabled ? "ON" : "OFF";
                        st.ToggleBtn.BackColor = st.Enabled ? AccentGreen : BtnNeutral;
                    }
                    _physicsBtn.Text = _physicsOn
                        ? "Physics Boost (F8): ON  [Torque x2 / Drag x0.5 / Grip x3]"
                        : "Physics Boost (F8): OFF  [Torque x2 / Drag x0.5 / Grip x3]";
                    _physicsBtn.BackColor = _physicsOn ? AccentGreen : BtnNeutral;
                });
            }
            catch { }
        }

        // ==================== ACTIONS ====================
        private void ToggleProfileCheat(int index)
        {
            if (index < 0 || index >= _cheatList.Count) return;
            var st = _cheatList[index];
            if (st.ValueInput != null)
                st.Value = (int)st.ValueInput.Value;
            st.Enabled = !st.Enabled;
            var ok = _engine.ApplyProfile(st.Desc, st.Value, st.Enabled);
            if (!ok) st.Enabled = !st.Enabled;
            RefreshHookButtons();
        }

        private void GrantXp()
        {
            uint amt = (uint)_xpInput.Value;
            Log("Grant XP (+" + amt + ")... Earn some XP in-game first if owner is not captured yet.");
            if (_engine.EnsureXpHook())
                _engine.GrantXp(amt);
            else
                Log("Could not install XP hook. See log above.");
        }

        private void UnlockEverything()
        {
            ExecuteSqlSeq("UNLOCK ALL",
                new[]
                {
                    new Func<string[]>(SqlFeatureCatalog.AutoshowUnlock),
                    new Func<string[]>(SqlFeatureCatalog.InstallFlags),
                    new Func<string[]>(SqlFeatureCatalog.AddAllCars),
                    new Func<string[]>(SqlFeatureCatalog.FreeCarPrices),
                });
        }

        private void AutoshowUnlock()
        {
            ExecuteSqlSeq("AUTOSHOW UNLOCK",
                new[] { new Func<string[]>(SqlFeatureCatalog.AutoshowUnlock) });
        }

        private void FreeUpgrades()
        {
            ExecuteSqlSeq("FREE UPGRADES",
                new[] { new Func<string[]>(SqlFeatureCatalog.FreeUpgrades) });
        }

        private void TogglePhysics()
        {
            if (!_physicsOn)
            {
                ExecuteSqlSeq("PHYSICS BOOST",
                    new[]
                    {
                        new Func<string[]>(SqlFeatureCatalog.MaxTraction),
                        new Func<string[]>(SqlFeatureCatalog.TorqueScale),
                        new Func<string[]>(SqlFeatureCatalog.DragScale),
                    });
                _physicsOn = true;
                Log("PHYSICS ENABLED — revert with END (or exit cleanly) before closing the game.");
            }
            else
            {
                ExecuteSqlSeq("PHYSICS REVERT",
                    new[]
                    {
                        new Func<string[]>(SqlFeatureCatalog.RevertMaxTraction),
                        new Func<string[]>(SqlFeatureCatalog.RevertTorqueScale),
                        new Func<string[]>(SqlFeatureCatalog.RevertDragScale),
                    });
                _physicsOn = false;
            }
            RefreshHookButtons();
        }

        private void RestoreAll()
        {
            Log("Reverting all SQL edits...");
            var seq = new[]
            {
                new Func<string[]>(SqlFeatureCatalog.RevertFreeCarPrices),
                new Func<string[]>(SqlFeatureCatalog.RevertFreeUpgrades),
                new Func<string[]>(SqlFeatureCatalog.RevertAutoshowUnlock),
                new Func<string[]>(SqlFeatureCatalog.RevertInstallFlags),
                new Func<string[]>(SqlFeatureCatalog.RevertUpgradePresets),
                new Func<string[]>(SqlFeatureCatalog.RevertFreeWheels),
                new Func<string[]>(SqlFeatureCatalog.RevertDriftScoreScalar),
                new Func<string[]>(SqlFeatureCatalog.RevertMaxTraction),
                new Func<string[]>(SqlFeatureCatalog.RevertTorqueScale),
                new Func<string[]>(SqlFeatureCatalog.RevertDragScale),
            };
            foreach (var s in seq)
            {
                foreach (var q in s()) { _sql.Execute(q); }
            }
            _anySqlApplied = false;
            _physicsOn = false;
            Log("SQL restored.");
            RefreshHookButtons();
        }

        private void ExecuteSqlSeq(string label, Func<string[]>[] seq)
        {
            if (!_engine.IsAttached)
            {
                Log(label + ": not attached to Forza Horizon 6.");
                return;
            }
            _anySqlApplied = true;
            Log(label + ": running SQL...");
            foreach (var generate in seq)
            {
                foreach (var q in generate())
                {
                    if (!_sql.Execute(q))
                        Log("SQL (" + label + ") failed on: " + q);
                }
            }
            Log(label + ": complete.");
        }

        // ==================== PROCESS WATCHER & HOTKEYS ====================
        private static int? FindFH6()
        {
            foreach (var name in new[] { "ForzaHorizon6", "forzahorizon6" })
            {
                try
                {
                    var procs = Process.GetProcessesByName(name);
                    try
                    {
                        if (procs.Length > 0) return procs[0].Id;
                    }
                    finally
                    {
                        foreach (var p in procs) p.Dispose();
                    }
                }
                catch { }
            }
            return null;
        }

        private void AttachmentLoop()
        {
            while (!_quit)
            {
                Thread.Sleep(2000);
                if (_engine.IsAttached) continue;

                if (_fh6Pid.HasValue)
                {
                    _fh6Pid = null;
                    foreach (var st in _cheatList) st.Enabled = false;
                    _physicsOn = false;
                    _anySqlApplied = false;
                    SetStatus("GAME EXITED — WAITING", AccentAmber);
                    RefreshHookButtons();
                }

                int? pid = FindFH6();
                if (pid == null || pid == _lastAttemptedPid) continue;
                _lastAttemptedPid = pid;

                Log("Forza Horizon 6 detected (PID=" + pid + "). Attaching...");
                if (_engine.Attach(pid.Value))
                {
                    _fh6Pid = pid;
                    _sql.Reset();
                    SetStatus("ATTACHED (PID " + pid.Value + ")", AccentGreen);
                    Log("Attached and ready.");
                }
                else
                {
                    Log("Attach failed. Retrying in 2s...");
                    _lastAttemptedPid = null;
                }
            }
        }

        private void HotkeyLoop()
        {
            var pressed = new HashSet<int>();
            while (!_quit)
            {
                Thread.Sleep(30);
                var fg = Native.GetForegroundWindow();
                if (fg == IntPtr.Zero) { pressed.Clear(); continue; }

                uint fgPid;
                Native.GetWindowThreadProcessId(fg, out fgPid);
                if (!_fh6Pid.HasValue || fgPid != (uint)_fh6Pid.Value)
                {
                    pressed.Clear();
                    continue;
                }

                if (TryKeyPressed(VK.F1, pressed)) RunOnUi(delegate { ToggleProfileCheat(0); });
                if (TryKeyPressed(VK.F2, pressed)) RunOnUi(delegate { ToggleProfileCheat(1); });
                if (TryKeyPressed(VK.F3, pressed)) RunOnUi(delegate { ToggleProfileCheat(2); });
                if (TryKeyPressed(VK.F4, pressed)) RunOnUi(delegate { ToggleProfileCheat(3); });
                if (TryKeyPressed(VK.F9, pressed)) RunOnUi(delegate { ToggleProfileCheat(4); });
                if (TryKeyPressed(VK.F10, pressed)) RunOnUi(delegate { ToggleProfileCheat(5); });
                if (TryKeyPressed(VK.F11, pressed)) RunOnUi(delegate { ToggleProfileCheat(6); });
                if (TryKeyPressed(VK.F12, pressed)) RunOnUi(delegate { ToggleProfileCheat(7); });

                if (TryKeyPressed(VK.F5, pressed)) RunOnUi(GrantXp);
                if (TryKeyPressed(VK.F6, pressed)) RunOnUi(UnlockEverything);
                if (TryKeyPressed(VK.F7, pressed)) RunOnUi(FreeUpgrades);
                if (TryKeyPressed(VK.F8, pressed)) RunOnUi(TogglePhysics);
                if (TryKeyPressed(VK.HOME, pressed)) RunOnUi(AutoshowUnlock);
                if (TryKeyPressed(VK.END, pressed)) RunOnUi(RestoreAll);
                if (TryKeyPressed(VK.DELETE, pressed))
                {
                    RunOnUi(Close);
                    break;
                }
            }
        }

        private void RunOnUi(Action action)
        {
            if (IsDisposed || !IsHandleCreated) return;
            try { BeginInvoke((MethodInvoker)delegate { action(); }); }
            catch { }
        }

        private static bool TryKeyPressed(int key, HashSet<int> pressed)
        {
            var st = Native.GetAsyncKeyState(key);
            bool down = (st & 0x8000) != 0;
            bool wasDown = pressed.Contains(key);
            if (down && !wasDown) { pressed.Add(key); return true; }
            if (!down && wasDown) { pressed.Remove(key); return false; }
            return false;
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            _quit = true;
            if (_anySqlApplied && _engine.IsAttached)
                RestoreAll();
            _engine.Dispose();
            base.OnFormClosing(e);
        }

        private static bool IsAdministrator()
        {
            try
            {
                var identity = WindowsIdentity.GetCurrent();
                var principal = new WindowsPrincipal(identity);
                return principal.IsInRole(WindowsBuiltInRole.Administrator);
            }
            catch { return false; }
        }
    }

    internal static class Program
    {
        [STAThread]
        private static void Main()
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new TrainerForm());
        }
    }
}