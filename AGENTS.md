# Debug-mod

Own bounded diagnostic observations, allocator accounting, clocks, statistics,
file identities, immutable evidence snapshots and capture comparison. Keep
child lifecycle and pipe I/O in process-mod, workload and qualification
policy in each consumer. No foreign dependencies. Use explicit caller
allocators; receipt collections use a caller-owned arena. Preserve unavailable
measurements and process identity, with checked bounds and exact errors.

Use the pinned Zig version, native Zig codegen and linker for test builds,
colocated proofs, zig-audit and formatting. Run `zig build check` before
committing. Keep accepted changes on main and publish coherent checkpoints.
