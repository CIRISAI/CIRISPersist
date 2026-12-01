#!/usr/bin/env bash
# Usage: readsites.sh <src-root> <method>...   -> per method: group counts; with -v: every site
# Groups:
#   T  test code (*_invariants.rs, fixture*, tests.rs, test_*.rs, store/backend_suite.rs, store/parity.rs)
#   I  backend implementations of the trait (store/sqlite.rs, store/postgres.rs, directory_double.rs, capsule proxy)
#   A  goes with the old door / planes / folds / gates
#   B  host surface (engine.rs, ffi/pyo3*, ffi/directory_capsule.rs, server/)
#   C  everything else (surviving modules)
ROOT=$1; shift; V=0; [ "$1" = -v ] && { V=1; shift; }
A_RE='federation/(admission|attestation_admit|family_admit|community_admit|group_amendment|group_plane|group_supersede_admit|directory_admit|consent_admit|evidence_admit|occurrence_admit|transport_admit|bootstrap_admission|self_roster|cosign|tier_ingest|attestation_apply|key_plane|membership_acceptance|precedence|verify_membership|roster_authority)\.rs|federation/edition2/(fold|ingest|group|occurrence|typed|voices|transport_rebind|head_rule|verdict|second_signer_voice|projection|door|admission_unit|self_check|standing|composite_verify|liveness|recovery_signer|attestation_emit)\.rs'
B_RE='src/engine\.rs|src/ffi/pyo3|src/ffi/directory_capsule\.rs|src/server/'
I_RE='src/store/(sqlite|postgres)\.rs|directory_double\.rs|src/ffi/(capsule|native_host)'
T_RE='_invariants\.rs|fixture|/tests?\.rs|/test_[a-z_]*\.rs|backend_suite\.rs|store/parity\.rs|/tests/'
# A site inside a `#[cfg(test)] mod x { ... }` block (brace-counted, approximate) is test code:
# its path is rewritten to end in /tests.rs so the T pattern catches it.
declare -A RANGES
ranges_of() { local f=$1; if [ -z "${RANGES[$f]+x}" ]; then RANGES[$f]=$(awk '
  { line=$0 }
  !inmod && prev ~ /^[[:space:]]*#\[cfg\(test\)\][[:space:]]*$/ && line ~ /^[[:space:]]*(pub(\([a-z]+\))? )?mod [a-z0-9_]+ \{/ { inmod=1; depth=0; s=NR }
  inmod { o=gsub(/\{/,"{",line); c=gsub(/\}/,"}",line); depth+=o-c; if (depth<=0) { printf "%d-%d ", s, NR; inmod=0 } }
  { prev=$0 }' "$f"); fi; echo "${RANGES[$f]}"; }
mark_inline_tests() { while IFS= read -r l; do f=${l%%:*}; rest=${l#*:}; n=${rest%%:*}; t=0; for r in $(ranges_of "$f"); do a=${r%-*}; b=${r#*-}; if [ "$n" -ge "$a" ] && [ "$n" -le "$b" ]; then t=1; break; fi; done; if [ $t = 1 ]; then echo "$f/tests.rs:$rest"; else echo "$l"; fi; done; }
for m in "$@"; do
  grep -rnE --include="*.rs" "[.:]${m}[[:space:]]*\(" "$ROOT" | grep -v "fn ${m}\b" | mark_inline_tests > /tmp/_rs.$$ || true
  if [ $V = 1 ]; then sed "s/^/$m\t/" /tmp/_rs.$$; continue; fi
  t=$(grep -Ec "$T_RE" /tmp/_rs.$$); nt=$(grep -Ev "$T_RE" /tmp/_rs.$$)
  i=$(printf "%s\n" "$nt" | grep -Ec "$I_RE"); r=$(printf "%s\n" "$nt" | grep -Ev "$I_RE")
  a=$(printf "%s\n" "$r" | grep -Ec "$A_RE"); r2=$(printf "%s\n" "$r" | grep -Ev "$A_RE")
  b=$(printf "%s\n" "$r2" | grep -Ec "$B_RE"); c=$(printf "%s\n" "$r2" | grep -Ev "$B_RE" | grep -c .)
  cm=$(printf "%s\n" "$r2" | grep -Ev "$B_RE" | grep . | cut -d: -f1 | sed 's#.*/src/##' | sort | uniq -c | sort -rn | awk '{printf "%s:%s ",$2,$1}')
  bm=$(printf "%s\n" "$r2" | grep -E "$B_RE" | cut -d: -f1 | sed 's#.*/src/##' | sort | uniq -c | sort -rn | awk '{printf "%s:%s ",$2,$1}')
  printf "%s\tT=%s I=%s A=%s B=%s C=%s\tB[%s]\tC[%s]\n" "$m" "$t" "$i" "$a" "$b" "$c" "$bm" "$cm"
done
rm -f /tmp/_rs.$$
