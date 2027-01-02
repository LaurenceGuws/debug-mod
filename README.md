# debug-mod

Dependency-free Zig diagnostic observations for benchmarks, simulations,
qualification and local telemetry. Linux process samplers report kernel
accounting, including root and bounded descendant memory and stable CPU
intervals. Allocation tracking counts requested Zig bytes and preserves the backing
allocator’s resize and remap behavior. The status-only sampler observes RSS
and threads without allocating or reading memory maps. Pixel helpers
compare native XRGB captures and decode the finite P6 capture envelope.
Evidence helpers stream SHA-256 identities, freeze executables and replace
typed JSON atomically. Statistics summarize finite, nonempty sample sets. Linux hardware counters
observe one thread’s user-mode cycles, instructions, cache and branch events.
Raw counts and enabled/running times accompany scaled estimates; unavailable
events retain their reason. Completed enum-tagged spans can be exported to
Perfetto trace-event JSON from caller-owned storage, after the observed work.

Import the `debug` module from the exact package revision. Choose the
individual observation namespace from `src/root.zig`.

## Optional process GPU observations

Call `gpu.read(io, arena, pid, start_ticks)` explicitly. The caller owns the
arena and chooses the process. A changed start tick rejects the sample.
No watcher, child discovery, external executable or mandatory GPU library.
The reader checks up to 4,096 descriptors, 16 KiB per DRM fdinfo and 64
unique clients. Count each driver/device/client identity once per snapshot.
Engine counters are cumulative nanoseconds; resident memory is in bytes by
region. Missing keys are unknown, not zeros. Different engines may overlap.

For process reads only an observed NVIDIA device descriptor enables optional runtime NVML
loading in a dynamically linked libc consumer. Graphics and compute lists
are not summed. Utilization is the latest matching sample within five seconds
and after process birth, with its driver timestamp in microseconds. A repeated
timestamp is not new data. Missing samples are null. The memory activity
percentage is not framebuffer occupancy. Non-atomic results may be partial.

Process encoder and decoder percentages share the existing sample timestamp.
Invalid video fields remain null independently. Board video rates are opt-in
and include each engine's own NVML sampling period in microseconds.

## Bounded intervals

Use `proc.observe` at each boundary. Select scheduler counters (main
thread only), storage, RSS or PSS independently. `proc.delta` rejects
changed PID/start ticks and decreasing counters. Compare within one boot;
the caller owns the monotonic clock and conversion from ticks to seconds.
`proc.findApp` matches visible executable basenames exactly, with at most
8,192 directory entries and 16 candidates. Require a complete unique match
and use `proc.verifyApp` at both boundaries to detect an executable change.

Keep one `gpu.Session` for an observation and defer its `deinit`.
`readProcess` checks descriptors at the boundaries; `readNvidia` can sample
between them without repeating the scan. `boards` explicitly selects
device counters by group. Match UUID and PCI address, never a device
index. Energy is cumulative mJ; power is a gauge in mW. A GPU receiving
data over PCIe reports RX. Query energy at boundaries rather than each tick.
Callers choose cadence, clear temporary storage between samples, and
deduplicate utilization timestamps before summarizing.

## Development

Use the Zig version pinned in `.zigversion`.

- `zig build test` runs the native tests with Zig alone.
- `zig build check` (also the default `zig build`) runs the same tests,
  checks formatting and runs `zig-audit check`. Install `zig-audit` on
  `PATH` and run from the Git checkout for this full gate.

## Ownership

Process and evidence collections borrow a caller-owned arena for their
lifetime. Tracking allocators require exclusive access or caller
synchronization.
