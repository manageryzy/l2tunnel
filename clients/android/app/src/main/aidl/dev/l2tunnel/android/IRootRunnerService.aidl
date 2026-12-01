package dev.l2tunnel.android;

/**
 * Shizuku UserService AIDL interface executed inside Shizuku's privileged process
 * (requires Shizuku running in Root mode / UID 0 for kernel L2 TAP and Fake TCP raw sockets).
 */
interface IRootRunnerService {
    /** Standard Shizuku graceful teardown transaction code. */
    void destroy() = 16777114;

    /** Effective UID of this UserService process (must be 0 for TAP / SOCK_RAW). */
    int getUid() = 1;

    /**
     * Launch the native Rust owner binary directly via ProcessBuilder (no shell interpolation).
     * Returns 0 on launch success, or a negative error code on rejection/failure.
     */
    int startNativeProcess(String binaryPath, in String[] args) = 2;

    /** Whether the currently supervised native child process is still running. */
    boolean isProcessAlive() = 3;

    /** Exit code once the child has exited, or -1 while still running or not started. */
    int getExitCode() = 4;

    /** Drains bounded buffered stdout/stderr lines (newline-separated) since the last call. */
    String drainOutput() = 5;

    /** Cleanly terminates the supervised native child process. */
    void stopNativeProcess() = 6;
}
