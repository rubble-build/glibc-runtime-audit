# glibc Runtime Audit

Behavioral audit suite for Linux glibc runtime closures.

This package contains C probe sources and Bash audit functions only: no
compiler, prebuilt binary, or provider-specific relocation initializer. It
verifies both precompiled and source-built glibc providers as well as copied
slim runtimes.

## Usage

Source `audit.bash` and call `glibc_runtime_audit AUDIT_DIR [OPTIONS...]`.
`glibc_runtime_audit_usage` describes the CLI options.

The caller supplies the Bash function `glibc_runtime_tool NAME [ARG...]` and
associative array `glibc_runtime_tools` mapping tool names to exact executable
paths. Required tools: `env`, `mkdir`, `realpath`, `sha256sum`, `uname`.
Dispatch must preserve any executor arguments. `CC` and `patchelf` are always
explicit arguments. Compilation starts with an empty environment and an empty
`PATH` unless `--compiler-path` names a declared tool directory.

## Behavioral Contract

Default-environment cases verify that loaded shared objects belong to the exact
allowed outputs and that NSS and gconv conversions work. Explicit
`LD_LIBRARY_PATH` and `GCONV_PATH` cases verify that caller-selected external
fixtures execute (signaled by exit 99); do not reject normal caller overrides
to enforce host isolation.

Allow only the tested artifact and its declared runtime outputs, never a whole
store. `standard` needs no privilege; `full` additionally requires permission
to create a private mount namespace and bind a passwd fixture. It never invokes
`sudo` or modifies global `/etc`. Lack of permission exits 2, not a skipped
PASS.

Exit codes:

- `0`: all applicable cases passed.
- `1`: a runtime dependency or behavior defect was observed.
- `2`: arguments, missing tools, unsupported platform/interface, preparation,
  or probe execution error.

Each invocation recompiles and runs the current target, preserving source/tool
hashes, commands, cases, and actual loaded paths in a new report directory
outside every allowed output (resolving existing symlink parents before writing
so inputs stay read-only).

The probe uses glibc's internal `__nss_configure_lookup` interface, restricted
to glibc 2.40/2.41. This interface boundary is not an artifact-level PASS:
retain actual reports for the provider, architecture, and output under
maintenance. Files/compat use local passwd; other explicitly supplied NSS
modules are loaded and initialized without requiring network services.
Conversion covers Latin-1 and ISO-2022-JP with its shared tables. This verifies
explicitly triggered paths; it is neither a general `dlopen` sandbox nor an
exhaustive closure proof.

## Testing

Run the Linux argument and report-location regression checks using Rubble's
managed tools:

```bash
rubble -q script --inherit-env ./tests/test-glibc-runtime-audit.mjs
```

## License

Licensed under the GNU General Public License v3.0. See [LICENSE](LICENSE).
