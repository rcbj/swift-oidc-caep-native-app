// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#if canImport(Glibc)
import Glibc
#elseif canImport(Darwin)
import Darwin
#endif

/// Process-wide hardening an app may opt in to. The library never calls it: it changes the whole process.
public enum ProcessHardening {
    /// Sets the core-file size limit to zero (`setrlimit(RLIMIT_CORE, 0)`), so a crash writes no core file
    /// holding tokens or keys. Returns whether the limit was set. On Linux the process stays `ptrace`-able by
    /// its owner and readable through `/proc/<pid>/mem`; `prctl(PR_SET_DUMPABLE, 0)` (not reachable from
    /// Swift, being variadic C) is the app's to call from C if it wants that as well.
    @discardableResult
    public static func disableCoreDumps() -> Bool {
        var limit = rlimit(rlim_cur: 0, rlim_max: 0)
        #if os(Linux)
        return setrlimit(__rlimit_resource_t(RLIMIT_CORE.rawValue), &limit) == 0
        #else
        return setrlimit(RLIMIT_CORE, &limit) == 0
        #endif
    }
}
