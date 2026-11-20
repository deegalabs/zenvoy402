# Shared reader for ci.yml (issue #42), sourced by check-workflows.sh and ci-ok.sh.
# It reads the block style ci.yml uses: `jobs:` at column 0, job keys at 2 spaces (`name:`,
# optionally followed by a comment), job settings at 4. check-workflows.sh refuses anything else,
# so ci-ok.sh can rely on the same reader.

# Prints one record per line, tab-separated:
#   J <job>            a job key
#   X <line>           a line at job-key level that is not a plain job key (quoted, flow style, ...)
#   L <job> <line>     a line inside a job block
wf_blocks() {
  awk '
    /^jobs:/ {in_jobs=1; next}
    in_jobs && /^[^ #]/ {in_jobs=0}
    !in_jobs {next}
    /^  [A-Za-z0-9_-]+:[[:space:]]*(#.*)?$/ {
      name=$0; sub(/^  /, "", name); sub(/:.*/, "", name); print "J\t" name; next
    }
    /^  [^ #]/ {print "X\t" $0; name=""; next}
    name != "" {print "L\t" name "\t" $0}
  ' "$1"
}

wf_jobs() { wf_blocks "$1" | awk -F'\t' '$1 == "J" {print $2}'; }

wf_odd_job_lines() { wf_blocks "$1" | awk -F'\t' '$1 == "X" {print $2}'; }

wf_job_block() {
  wf_blocks "$1" | awk -F'\t' -v job="$2" '$1 == "L" && $2 == job {print substr($0, length($1) + length($2) + 3)}'
}

# The only gate form check-workflows.sh accepts, as an ERE on the job-level line.
WF_GATE_RE="^    if: needs\.changes\.outputs\.[a-z_]+ == 'true'( && needs\.changes\.outputs\.[a-z_]+ == 'true')*[[:space:]]*\$"

# Prints the names of the `changes` outputs a job's gate requires, or nothing if the job has no
# gate in the accepted form.
wf_job_gate() {
  wf_job_block "$1" "$2" | grep -E "$WF_GATE_RE" | grep -oE 'needs\.changes\.outputs\.[a-z_]+' | sed 's/.*\.//' || true
}
