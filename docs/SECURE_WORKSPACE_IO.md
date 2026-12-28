# Secure workspace file access

AegisChain now includes a POSIX descriptor-based read primitive in
`aegischain.secure_io`.

## Why this exists

A prior path-validation flow resolved a target and checked that it remained
inside the workspace, but adapters later reopened files by pathname. A
filesystem entry could be replaced between those operations (TOCTOU). A
resolved pathname is not a durable authorization boundary.

## API

- `read_regular_file_nofollow(path, max_bytes=...)` opens a regular file
  without following symlinks in any parent or final path component.
- `read_workspace_file(path, workspace_root, max_bytes=...)` walks each
  component relative to an open directory descriptor, rejects symlinks at
  every level, requires a regular final file, and enforces a byte limit.

On POSIX, directory-relative opens plus `O_NOFOLLOW` prevent an attacker from
substituting a symlink between a prior path check and the actual open. Reads
use the opened file descriptor, not a second pathname lookup.

## Current integration boundary

Manifest loading now uses `read_regular_file_nofollow`, which traverses every parent directory from the filesystem root with `O_NOFOLLOW`; symlinked ancestors and final components are rejected. The workspace reader also rejects a symlinked workspace root and parent traversal. Workspace target readers are **not yet all migrated**. Existing adapters that call
`Path.read_bytes()`, `stat()`, or `rglob()` still have path-based race
exposure and must not be described as TOCTOU-safe. The next integration phase
must migrate each input reader and directory enumerator to descriptor-based
access, then add adversarial replacement tests.

The implementation currently fails closed on platforms without POSIX
`O_NOFOLLOW` and `O_DIRECTORY` semantics. It does not claim Windows
reparse-point safety. No file is modified, and no network access is performed.
