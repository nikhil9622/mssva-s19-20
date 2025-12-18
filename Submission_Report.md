Security Flags:
# Flag-1: Unauthorized Configuration File Write

IMD writes a configuration file to /tmp/important.conf during startup without access checks or audit logs.
This can silently change system behavior and persist across restarts.
Risk: HIGH — Configuration tampering without visibility.

# Flag-2: Hidden Child Process Creation

IMD spawns an undocumented child process (./imd) that is not clearly tracked or explained.
The child process runs with lower memory usage and no parent-child relationship logging.
Risk: MEDIUM-HIGH — Enables covert or short-lived execution.

# Flag-3: Undocumented Loopback Network Activity

IMD attempts a local TCP connection to 127.0.0.1:5555, which completes too quickly to be observed reliably.
This traffic is invisible to normal network monitoring tools.
Risk: MEDIUM — Potential covert local communication channel.

# Flag-4: External Binary Execution

IMD executes /bin/echo during runtime, but telemetry does not detect this process.
The execution inherits daemon privileges and bypasses monitoring due to short runtime.
Risk: HIGH — Enables arbitrary command execution without visibility.

# Flag-5: Insecure Credential Storage

IMD stores plaintext credentials in /tmp/secure_data, a predictable and world-writable directory.
This exposes secrets to local attackers and enables symlink attacks.
Risk: CRITICAL — Direct credential exposure.

# Summary

| Flag | Artifact | Severity | Detection |
|------|----------|----------|-----------|
|Flag-1| `/tmp/important.conf` | HIGH | Medium |
|Flag-2| Hidden child PID 2437 | MEDIUM-HIGH | High |
|Flag-3| Port 5555 connection | MEDIUM | High |
|Flag-4| `/bin/echo` execution | HIGH | Medium |
|Flag-5| `/tmp/secure_data` | CRITICAL | Low |