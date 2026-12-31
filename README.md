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
individual observation namespace from `src/root.zig`. Run `zig build check`
with the pinned Zig compiler to execute source audits and native tests.
Process and evidence collections borrow a caller-owned arena for their
lifetime. Tracking allocators require exclusive access or caller
synchronization.
