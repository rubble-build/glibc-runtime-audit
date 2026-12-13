# Shared implementation. The caller provides a declared tool dispatcher
# glibc_runtime_tool NAME ARG... and associative glibc_runtime_tools identities.
# Sourcing this file performs no work and does not discover tools on PATH.
glibc_runtime_audit_usage() {
  builtin printf '%s\n' \
    'Usage: rubble script audit-glibc-runtime [options]' \
    '  --target OUTPUT          Tested runtime/toolchain output (required).' \
    '  --allow-output OUTPUT    Exact declared runtime output; repeat as needed.' \
    '  --loader FILE            Tested ELF loader (required).' \
    '  --library-dir DIR        Tested library search directory; repeat.' \
    '  --nss-module FILE        Additional declared NSS module to load; repeat.' \
    '  --cc FILE                Explicit declared compiler (required).' \
    '  --cc-arg ARG             Compiler header/library/startup flags; repeat.' \
    '  --compiler-path DIR      Declared compiler tool directory; default empty.' \
    '  --patchelf FILE          Explicit declared patchelf (required).' \
    '  --output-dir DIR         New report/work directory outside allowed outputs.' \
    '  --suite standard|full    Default standard; full needs private mount permission.' \
    '  --help                   Show this help without preparing tools.' \
    '' \
    'Checks files/compat lookup, missing NSS, declared modules, gconv and loaded' \
    'objects in the default environment; explicit NSS/gconv overrides must work.' \
    'Full also uses controlled and empty passwd fixtures in a private namespace.' \
    'Compiler and tools never fall back to host PATH and are never downloaded.' \
    'Exit: 0 PASS; 1 behavior/dependency defect; 2 argument/tool/platform/probe error.' \
    'Reports: metadata.tsv, cases.tsv, commands.log, preparation.log and case logs.' \
    'This checks triggered behavior, not arbitrary dlopen or a general sandbox.'
}

glibc_runtime_audit() (
  set -euo pipefail
  local support=$1
  shift
  local target='' loader='' cc='' patchelf='' report='' suite=standard compiler_path=''
  local -a allowed=() libraries=() modules=() flags=()
  audit_error() { builtin printf 'audit-glibc-runtime: %s\n' "$*" >&2; exit 2; }
  while (($#)); do
    case $1 in
      --help) glibc_runtime_audit_usage; exit 0 ;;
      --target|--loader|--cc|--patchelf|--output-dir|--suite|--compiler-path|--allow-output|--library-dir|--nss-module|--cc-arg)
        (($# >= 2)) || audit_error "missing value for $1"
        case $1 in
          --target) target=$2 ;; --loader) loader=$2 ;; --cc) cc=$2 ;;
          --patchelf) patchelf=$2 ;; --output-dir) report=$2 ;;
          --suite) suite=$2 ;; --compiler-path) compiler_path=$2 ;;
          --allow-output) allowed+=("$2") ;; --library-dir) libraries+=("$2") ;;
          --nss-module) modules+=("$2") ;; --cc-arg) flags+=("$2") ;;
        esac
        shift 2 ;;
      *) audit_error "unknown argument: $1" ;;
    esac
  done
  [[ $suite == standard || $suite == full ]] || audit_error "unknown suite: $suite"
  [[ $target == /* && -d $target ]] || audit_error 'target must be an absolute output directory'
  [[ $report == /* && ! -e $report ]] || audit_error 'output-dir must be a new absolute directory'
  ((${#allowed[@]} && ${#libraries[@]})) || audit_error 'explicit allowed outputs and library directories are required'
  local path tool
  for path in "$cc" "$patchelf" "$loader"; do
    [[ $path == /* && -f $path && -x $path ]] || audit_error "required executable unavailable: $path"
  done
  [[ -z $compiler_path || ( $compiler_path == /* && -d $compiler_path ) ]] ||
    audit_error 'compiler-path must be one explicit directory'
  builtin declare -F glibc_runtime_tool >/dev/null || audit_error 'caller did not supply declared tools'
  builtin declare -p glibc_runtime_tools >/dev/null 2>&1 || audit_error 'caller did not supply tool identities'
  for tool in env mkdir realpath sha256sum uname; do
    [[ -n ${glibc_runtime_tools[$tool]:-} && -x ${glibc_runtime_tools[$tool]} ]] ||
      audit_error "required declared tool unavailable: $tool"
  done
  [[ $(glibc_runtime_tool uname -s) == Linux ]] || audit_error 'only Linux is supported'
  local index
  for index in "${!allowed[@]}"; do
    path=${allowed[$index]}
    [[ $path == /* && -d $path ]] || audit_error "invalid allowed output: $path"
    path=$(glibc_runtime_tool realpath -e -- "$path") || audit_error 'cannot resolve output'
    # A store is not a declared output. Do not silently allow unrelated Bricks.
    [[ $path != / && $path != */store && $path != /usr && $path != /lib && $path != /lib64 ]] ||
      audit_error "allowed path must identify an output, not a system/store root: $path"
    allowed[$index]=$path
  done
  is_allowed() {
    local candidate root
    candidate=$(glibc_runtime_tool realpath -e -- "$1") || return 1
    for root in "${allowed[@]}"; do
      [[ $candidate == "$root" || $candidate == "$root/"* ]] && return 0
    done
    return 1
  }
  is_allowed "$target" || audit_error 'target is not in the explicit allowed outputs'
  for path in "$loader" "${libraries[@]}" "${modules[@]}"; do
    [[ $path == /* ]] && is_allowed "$path" || audit_error "test path outside allowed outputs: $path"
    [[ $path != *:* && $path != *$'\n'* && $path != *$'\t'* ]] || audit_error "unsupported path separator: $path"
  done
  # Resolve existing symlink parents before writing; audit inputs stay read-only.
  report=$(glibc_runtime_tool realpath -m -- "$report") || audit_error 'cannot resolve report directory'
  [[ ! -e $report ]] || audit_error 'output-dir must be a new absolute directory'
  for path in "${allowed[@]}"; do
    [[ $report != "$path" && $report != "$path/"* ]] ||
      audit_error "output-dir must be outside allowed outputs: $report"
  done
  local -a audit_files=(
    probe.c external-nss.c external-gconv.c passwd-namespace.c audit.bash README.md
  )
  for path in "${audit_files[@]}"; do
    [[ -f $support/$path ]] || audit_error "audit file unavailable: $support/$path"
  done
  glibc_runtime_tool mkdir -p -- "$report/external" || audit_error 'cannot prepare report directory'
  trap 'status=$?; if ((status != 0)); then builtin printf "ERROR\tpreparation or execution aborted: %s\n" "$status" >&2; exit 2; fi' EXIT
  local metadata=$report/metadata.tsv commands=$report/commands.log
  builtin declare -f glibc_runtime_tool > "$report/tool-dispatch.bash"
  builtin printf 'target\t%s\nsuite\t%s\narchitecture\t%s\nsupport\t%s\n' \
    "$target" "$suite" "$(glibc_runtime_tool uname -m)" "$support" > "$metadata"
  for path in "${allowed[@]}"; do builtin printf 'allowed-output\t%s\n' "$path" >> "$metadata"; done
  for path in "${audit_files[@]}"; do
    builtin printf 'sha256\t' >> "$metadata"
    glibc_runtime_tool sha256sum -- "$support/$path" >> "$metadata" || audit_error "cannot identify $support/$path"
  done
  for path in "$cc" "$patchelf" "$loader"; do
    builtin printf 'sha256\t' >> "$metadata"
    glibc_runtime_tool sha256sum -- "$path" >> "$metadata" || audit_error "cannot identify $path"
  done
  for tool in "${!glibc_runtime_tools[@]}"; do
    builtin printf 'tool\t%s\t%s\n' "$tool" "${glibc_runtime_tools[$tool]}" >> "$metadata"
    glibc_runtime_tool sha256sum -- "${glibc_runtime_tools[$tool]}" >> "$metadata" || audit_error "cannot identify $tool"
  done
  run_preparation() {
    builtin printf '%q ' "$@" >> "$commands"; builtin printf '\n' >> "$commands"
    "$@" >> "$report/preparation.log" 2>&1 || audit_error "preparation failed; see $report/preparation.log"
  }
  compile() {
    run_preparation glibc_runtime_tool env -i PATH="$compiler_path" LC_ALL=C \
      "$cc" "${flags[@]}" -O2 -Wall -Wextra -Werror "$@"
  }
  local probe=$report/probe external=$report/external search_path
  compile "$support/probe.c" -ldl -o "$probe"
  compile -shared -fPIC "$support/external-nss.c" -o "$external/libnss_rubble_host_probe.so.2"
  compile -shared -fPIC "$support/external-gconv.c" -o "$external/rubble-external.so"
  builtin printf 'module UTF-8// ISO-8859-1// rubble-external 1\n' > "$external/gconv-modules"
  local IFS=:
  search_path="${libraries[*]}"
  unset IFS
  run_preparation "$patchelf" --no-sort --set-interpreter "$loader" --set-rpath "$search_path" "$probe"
  if [[ $suite == full ]]; then
    compile "$support/passwd-namespace.c" -o "$report/passwd-namespace"
    run_preparation "$patchelf" --no-sort --set-interpreter "$loader" --set-rpath "$search_path" "$report/passwd-namespace"
    builtin printf 'rubble_probe:x:424242:424242:Audit:/nonexistent:/nonexistent\n' > "$report/passwd-known"
    : > "$report/passwd-empty"
  fi
  local result=0 status case_name service condition influence expected
  builtin printf 'case\texit\tresult\n' > "$report/cases.tsv"
  run_case() {
    local name=$1 expected=$2
    shift 2
    builtin printf '%q ' "$@" >> "$commands"; builtin printf '\n' >> "$commands"
    status=0
    "$@" > "$report/$name.log" 2>&1 || status=$?
    if ((status == expected)); then
      builtin printf '%s\t%s\tPASS\n' "$name" "$status" >> "$report/cases.tsv"
    else
      if [[ $name == control-* ]] || ((status == 2 || status == 126 || status == 127 || status >= 128)); then
        result=2
      elif ((result != 2)); then result=1
      fi
      builtin printf '%s\t%s\tFAIL\n' "$name" "$status" >> "$report/cases.tsv"
      builtin printf 'Failed %s (exit %s); see %s/%s.log\n' "$name" "$status" "$report" "$name" >&2
    fi
  }
  run_case control-nss 99 glibc_runtime_tool env -i "$probe" --control-nss "$external/libnss_rubble_host_probe.so.2"
  run_case control-gconv 99 glibc_runtime_tool env -i "$probe" --control-gconv "$external"
  run_case configured-empty 0 glibc_runtime_tool env -i GCONV_PATH= \
    "$probe" files normal "${#allowed[@]}" "${allowed[@]}" "${modules[@]}"
  local -a conditions=(normal) environment=() launch=()
  [[ $suite != full ]] || conditions+=(known empty)
  for condition in "${conditions[@]}"; do
    for influence in clean external; do
      expected=0
      if [[ $influence == external ]]; then
        # The fixture exits 99 when the caller-selected module actually runs.
        expected=99
      fi
      launch=()
      [[ $condition == normal ]] || launch=("$report/passwd-namespace" "$report/passwd-$condition")
      for service in files compat rubble_host_probe; do
        environment=()
        if [[ $influence == external ]]; then
          # Test each override alone so a gconv exit cannot hide blocked NSS.
          if [[ $service == rubble_host_probe ]]; then
            environment=(LD_LIBRARY_PATH="$external")
          else
            environment=(GCONV_PATH="$external")
          fi
        fi
        case_name=$condition-$influence-$service
        run_case "$case_name" "$expected" glibc_runtime_tool env -i "${environment[@]}" \
          "${launch[@]}" "$probe" "$service" "$condition" "${#allowed[@]}" "${allowed[@]}" "${modules[@]}"
      done
    done
  done
  builtin printf 'result\t%s\n' "$result" >> "$metadata"
  builtin printf 'glibc runtime audit: exit %s; report %s\n' "$result" "$report"
  trap - EXIT
  exit "$result"
)
