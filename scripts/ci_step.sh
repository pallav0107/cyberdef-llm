#!/usr/bin/env bash
# One step of the `cyberdef pipeline` workflow. The workflow lists each machine's steps; the work lives here, so the
# Box GPU and Spark jobs run identical logic.
#   scripts/ci_step.sh plan|checks|dataset|train|test|grade|provenance|status   (bank|funnel: standalone bank tools)
# Inputs arrive as env: MACHINE (gpu-box|spark), MODEL, STEPS, TAG, DATA, TEST_SET, SCORER, ACK_OOM,
# TRAIN_FLAGS, BANK_FLAGS (flags are space-separated, no quoting). `plan` writes $RUNNER_TEMP/cyberdef_plan.env and
# `test` writes $RUNNER_TEMP/cyberdef_result.env; later steps read them.
set -eo pipefail
STEP="${1:?step name}"
CYBERDEF_REPO="${CYBERDEF_REPO:-$(cd "$(dirname "$0")/.." && pwd)}"; cd "$CYBERDEF_REPO" || exit 1
T="${RUNNER_TEMP:-/tmp}"; PLAN="$T/cyberdef_plan.env"; RES="$T/cyberdef_result.env"
if [ "$STEP" != plan ] && [ "$STEP" != manifest ] && [ "$STEP" != cot_eval ]; then [ -f "$PLAN" ] || { echo "::error::no plan for this job (step 1 did not run)"; exit 1; }; source "$PLAN"; fi
[ -f "$RES" ] && source "$RES"
PY="${CYBERDEF_PY:-python3}"
LOCK=.box_gpu.lock; [ "$MACHINE" = spark ] && LOCK=.spark_ci.lock
SUMMARY="${GITHUB_STEP_SUMMARY:-/dev/null}"
wait_mem() { until [ "$(awk '/MemAvailable/{print int($2/1048576)}' /proc/meminfo)" -ge "$1" ]; do echo "waiting: need $1 GB MemAvailable"; sleep 60; done; }
spark_env() { source scripts/gpu_job_lib.sh; source scripts/imp_job_lib.sh 2>/dev/null || true; export IMP_PYLIB=/work/imp_pylib; }
take_gpu() { exec 9>"$LOCK"; echo "waiting for the $MACHINE GPU lock..."; flock 9; }
gpu_free_check() {   # box only, after the lock: the 24 GB card must be (nearly) free before a model is loaded on it
  [ "$MACHINE" = gpu-box ] || return 0
  local free; free=$(nvidia-smi --query-gpu=memory.free --format=csv,noheader,nounits 2>/dev/null | head -1)
  if [ "${free:-0}" -lt 20000 ]; then
    echo "::error::the box GPU has only ${free:-?} MiB free; these processes hold it:"
    nvidia-smi --query-compute-apps=pid,process_name,used_memory --format=csv,noheader 2>/dev/null
    ollama ps 2>/dev/null | tail -n +2
    exit 1
  fi
  echo "box GPU free: ${free} MiB"
}
# Spark memory a step needs (GB), from the model size: 4-bit QLoRA training ~0.7 GB/B + 24 activations (>= 40);
# bf16 testing ~2.1 GB/B + 12. Unknown size -> the 32B figure.
need_gb() { python3 -c "import sys; p=float(sys.argv[2] or 32); print(max(40, int(0.7*p+24)) if sys.argv[1]=='train' else int(2.1*p+12))" "$1" "${P_params_b:-}"; }
# While a CI step waits for or uses Spark, the Spark queue starts nothing new (a job already running finishes normally).
# The claim holds this step's PID, so a cancelled or crashed step stops blocking the queue on its own.
# Every file the pipeline runs on BOTH machines (box-only execution-oracle modules excluded). Both machines must hold
# byte-identical copies, or the "same steps, same data" comparison is not a comparison.
CODE_FILES="scripts/ci_step.sh scripts/ci_plan.py scripts/ci_route.py scripts/ci_checks.sh scripts/ci_gate.py scripts/ci_provenance.py
  scripts/ci_bank_funnel.py scripts/ci_schema_control.py scripts/ci_per_class.py scripts/ci_data_hygiene.py scripts/imp_train.py scripts/imp_selective.py scripts/imp_zs_probe.py
  scripts/imp_trace_bank.py scripts/imp_bank_merge.py scripts/imp_bank_strictx.py scripts/imp_build_cot_items.py scripts/reason_C_witness.py"
k5_pin() {   # sha256 pinned for a round-5 file in acceptance/improve/k5_pins.json ("" when absent)
  python3 -c "import json, sys; print(json.load(open('acceptance/improve/k5_pins.json')).get(sys.argv[1], ''))" "$1" 2>/dev/null
}
k6_pin() {   # sha256 pinned for a round-6 file in acceptance/improve/k6_pins.json ("" when absent)
  python3 -c "import json, sys; print(json.load(open('acceptance/improve/k6_pins.json')).get(sys.argv[1], ''))" "$1" 2>/dev/null
}
k6_adapter_pin() {   # sha256 pinned for an adapter's adapter_model.safetensors in acceptance/improve/k6_pins.json ("" when absent)
  python3 -c "import json, sys; print((json.load(open('acceptance/improve/k6_pins.json')).get('adapters') or {}).get(sys.argv[1], ''))" "$1" 2>/dev/null
}
k7_pin() {   # sha256 pinned for a round-7 file in acceptance/improve/k7_pins.json ("" when absent)
  python3 -c "import json, sys; print(json.load(open('acceptance/improve/k7_pins.json')).get(sys.argv[1], ''))" "$1" 2>/dev/null
}
k7_adapter_pin() {   # sha256 pinned for an adapter's adapter_model.safetensors in acceptance/improve/k7_pins.json ("" when absent)
  python3 -c "import json, sys; print((json.load(open('acceptance/improve/k7_pins.json')).get('adapters') or {}).get(sys.argv[1], ''))" "$1" 2>/dev/null
}
k8_pin() {   # sha256 pinned for a round-8 file in acceptance/improve/k8_pins.json ("" when absent)
  python3 -c "import json, sys; print(json.load(open('acceptance/improve/k8_pins.json')).get(sys.argv[1], ''))" "$1" 2>/dev/null
}
k8a_pin() {   # sha256 pinned for a round-8 stage 3a file in acceptance/improve/k8_pins_3a.json ("" when absent)
  python3 -c "import json, sys; print(json.load(open('acceptance/improve/k8_pins_3a.json')).get(sys.argv[1], ''))" "$1" 2>/dev/null
}
k8a_verified() {   # round 8 stage 3a: the pre-registration, the pins, both advisory scorers and imp_selective.py are committed and unmodified (see k7_committed_clean)
  local f
  for f in acceptance/improve/R8_STAGE3A_PREREG_2026-12-05.md acceptance/improve/k8_pins_3a.json scripts/r8_adv_score_3a.py scripts/r8_adv_score.py scripts/imp_selective.py; do
    k7_committed_clean "$f" || { echo "::error::$f is not committed and unmodified (git tracked and clean vs HEAD, or in CI identical to the file at GITHUB_SHA): stage 3a refused"; return 1; }
  done
}
k7_ci_mode() {   # 0 = CI (GITHUB_SHA and GITHUB_REPOSITORY both set and well formed), 1 = git mode (neither set), 2 = REFUSED (reason on stderr): exactly one set (no git fallback), a GITHUB_SHA that is not 40 lowercase hex, a GITHUB_REPOSITORY that is not owner/name, or a foreign CI_RAW_BASE without CYBERDEF_OFFLINE_TEST=1
  local sha=${GITHUB_SHA:-} repo=${GITHUB_REPOSITORY:-} base=${CI_RAW_BASE:-}
  [ -z "$sha" ] && [ -z "$repo" ] && return 1
  if [ -z "$sha" ] || [ -z "$repo" ]; then echo "::error::exactly one of GITHUB_SHA and GITHUB_REPOSITORY is set: refused (no git fallback)" >&2; return 2; fi
  [[ $sha =~ ^[0-9a-f]{40}$ ]] || { echo "::error::GITHUB_SHA must be 40 lowercase hex digits (a commit, not a branch name): refused" >&2; return 2; }
  { [[ $repo =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] && case "/$repo/" in */./*|*/../*) false ;; esac; } || { echo "::error::GITHUB_REPOSITORY must be owner/name (letters, digits, _ . -): refused" >&2; return 2; }
  while [ "${base%/}" != "$base" ]; do base=${base%/}; done
  if [ -n "$base" ] && [ "$base" != https://raw.githubusercontent.com ] && [ "${CYBERDEF_OFFLINE_TEST:-}" != 1 ]; then
    echo "::error::CI_RAW_BASE is not honoured in CI (the base is always https://raw.githubusercontent.com; CYBERDEF_OFFLINE_TEST=1 is for offline tests only): refused" >&2; return 2
  fi
  return 0
}
k7_committed_clean() {   # file [copy]: 0 when file is committed and unmodified; the bytes verified are those of `copy` (a private copy the caller then parses: one read) or of file itself. CI (GITHUB_SHA + GITHUB_REPOSITORY, see k7_ci_mode; Spark's checkout is an rsync copy, not a git repo): sha256 == sha256 of the same path at that commit fetched over https without redirects, a failed fetch refuses. Neither set: git tracked and identical to HEAD. Refused env: 1
  local f=$1 src=${2:-$1} tmp code base rc proto=(--proto =https)
  [ -f "$f" ] || return 1
  k7_ci_mode && rc=0 || rc=$?
  [ "$rc" != 2 ] || return 1
  if [ "$rc" = 0 ]; then
    base=${CI_RAW_BASE:-https://raw.githubusercontent.com}; base=${base%/}
    [ "${CYBERDEF_OFFLINE_TEST:-}" != 1 ] || proto=()   # an offline test serves from http://127.0.0.1
    tmp=$(mktemp) || return 1
    code=$(curl -sS --max-time 20 "${proto[@]}" --max-redirs 0 -o "$tmp" -w '%{http_code}' "$base/$GITHUB_REPOSITORY/$GITHUB_SHA/$f" 2>/dev/null) || code=000
    if [ "$code" = 200 ] && [ -s "$tmp" ] && [ "$(sha256sum "$tmp" | cut -c1-64)" = "$(sha256sum "$src" | cut -c1-64)" ]; then rm -f "$tmp"; return 0; fi
    rm -f "$tmp"; return 1
  fi
  git ls-files --error-unmatch "$f" >/dev/null 2>&1 && git show "HEAD:$f" 2>/dev/null | cmp -s - "$src"
}
k7_decision_sha() {   # sha256 the committed, unmodified K7 gate decision records for a carrier adapter ("" when there is no decision or it lists none); returns 3 when the decision file exists but is not committed and unmodified (see k7_committed_clean) or is unreadable. ONE read: the file is copied once, the copy is verified and the copy is parsed
  local f=results/k7/gate_decision.json cp rc=0
  [ -e "$f" ] || return 0
  cp=$(mktemp) || return 3
  cp -- "$f" "$cp" 2>/dev/null || { rm -f "$cp"; return 3; }
  k7_committed_clean "$f" "$cp" || { rm -f "$cp"; return 3; }
  python3 -c "import json, sys; print((json.load(open(sys.argv[1])).get('carrier_adapter_sha256') or {}).get(sys.argv[2], ''))" "$cp" "$1" 2>/dev/null || rc=3
  rm -f "$cp"
  return $rc
}
code_manifest() { { printf '%s\n' $CODE_FILES; ls src/cyberdef/*.py | grep -v -E '/(exec_harness|exec_oracle|feed)\.py$'; } \
                  | sort | while read -r f; do [ -f "$f" ] && sha256sum "$f" || echo "MISSING  $f"; done; }
# Pre-registered CoT evaluation (as in the queue jobs P60/P61/P86): SC-CoT greedy generation with vLLM, 4096 tokens,
# verdict-token probability. gpu-util 0.45 as pre-registered, raised only when a larger model needs more to load.
# addendum 3k: on the fair tests (J3s, J4s) every CoT-scored model is decoded K=3 times in shuffled case order (seeds 1-3).
# <out> holds seed 1; <out>_k2.json and <out>_k3.json hold seeds 2 and 3. The verdict averages p_vuln per case (scripts/imp_verdict.py).
cot_k() { case "$(basename "$1")" in j3s_*|j4s_*) echo 3 ;; *) echo 1 ;; esac; }   # cases-file -> K
cot_out() { if [ "$2" -le 1 ]; then echo "$1"; else echo "${1%.json}_k$2.json"; fi; }   # out k -> file of decode k
cot_eval_here() {   # model  adapter-tag-or-''  cases-file  out
  claim_spark; spark_env
  # vLLM reserves gpu-util x 121 GB of Spark's UNIFIED memory: bf16 weights ~1.92 GB/B + 14 GB for KV and activations, and
  # 25 GB must stay free beyond it (15 Nov: a 27B at 0.65 = ~78 GB with ~10 GB spare froze Spark; no OOM kill).
  local U AD=(); U=$(python3 -c "import sys; p=float(sys.argv[1] or 32); print(round(max(0.45, min(0.85, (1.92*p+14)/120)), 2))" "${P_params_b:-}")
  export MEM_GB=$(python3 -c "print(int($U*121))"); echo "CoT eval: gpu-util $U (~${MEM_GB} GB) for ${P_params_b:-?}B"
  wait_mem $((MEM_GB + 25)); take_gpu
  [ -n "$2" ] && AD=(--adapter "out/imp_$2")
  local K k SHF; K=$(cot_k "$3")
  for k in $(seq 1 "$K"); do
    SHF=(); [ "$K" -gt 1 ] && SHF=(--shuffle-seed "$k")
    gdock '' scripts/imp_eval_cot.py --model "$1" "${AD[@]}" --cases-file "$3" --out "$(cot_out "$4" "$k")" --max-tokens 4096 \
      --gpu-util "$U" "${SHF[@]}" --meta "ci test run=${GITHUB_RUN_ID:-} sha=${GITHUB_SHA:-} trained_on=${TRAINED_ON:-$MACHINE} decode=$k/$K"
  done
  flock -u 9
}
claim_spark() { [ "$MACHINE" = spark ] || return 0; echo "$$ $STEP ${GITHUB_RUN_ID:-local}" > "$CYBERDEF_REPO/.ci_priority"
                trap 'grep -q "^$$ " "$CYBERDEF_REPO/.ci_priority" 2>/dev/null && rm -f "$CYBERDEF_REPO/.ci_priority"' EXIT; }

case "$STEP" in
plan)
  # drift guard: this runner executes the CI scripts in $CYBERDEF_REPO, so they must match the commit being run
  k7_ci_mode && ci_rc=0 || ci_rc=$?
  [ "$ci_rc" != 2 ] || exit 1   # a malformed or half-set CI environment is refused here too (the reason is printed by k7_ci_mode)
  if [ "$ci_rc" = 0 ]; then
    checked=0
    for f in scripts/ci_step.sh scripts/ci_plan.py scripts/ci_checks.sh scripts/ci_route.py; do
      if want=$(curl -fsS --max-time 20 --proto =https --max-redirs 0 "https://raw.githubusercontent.com/$GITHUB_REPOSITORY/$GITHUB_SHA/$f" | sha256sum | cut -c1-64); then
        [ "$want" = "$(sha256sum "$f" | cut -c1-64)" ] || { echo "::error::$CYBERDEF_REPO/$f on $MACHINE is not the version in commit ${GITHUB_SHA:0:7}; sync it, then re-run"; exit 1; }
        checked=$((checked + 1))
      else
        echo "::warning::could not fetch $f at ${GITHUB_SHA:0:7} to check this machine's copy"
      fi
    done
    echo "CI scripts on $MACHINE match commit ${GITHUB_SHA:0:7} ($checked/4 checked)"
  fi
  # the two machines must run identical pipeline code (the box can read Spark; Spark compares with the box's last manifest)
  code_manifest > "$T/code_here.txt"
  if [ "$MACHINE" = gpu-box ]; then
    SPARK=$(cd scripts && python3 -c "import ci_pipeline as c; print(c.SPARK + ' ' + c.SPARK_REPO)" 2>/dev/null) || SPARK=""
    if [ -n "$SPARK" ] && ssh -o BatchMode=yes -o ConnectTimeout=10 "${SPARK%% *}" "cd ${SPARK#* } && bash scripts/ci_step.sh manifest" > "$T/code_other.txt" 2>/dev/null; then
      ssh -o BatchMode=yes -o ConnectTimeout=10 "${SPARK%% *}" "cat > ${SPARK#* }/results/ci_code_manifest_box.txt" < "$T/code_here.txt" || true
    else
      echo "::warning::could not read Spark's code fingerprint"; : > "$T/code_other.txt"
    fi
  else
    if [ -s results/ci_code_manifest_box.txt ]; then cp results/ci_code_manifest_box.txt "$T/code_other.txt"
    else echo "::warning::no box code fingerprint on Spark yet (it arrives with the next GPU run)"; : > "$T/code_other.txt"; fi
  fi
  if [ -s "$T/code_other.txt" ]; then
    if ! diff -q "$T/code_here.txt" "$T/code_other.txt" >/dev/null; then
      echo "::error::pipeline code differs between the box and Spark; run scripts/ci_sync_spark.sh on the box, then re-run. Differing files:"
      diff <(awk '{print $2, $1}' "$T/code_here.txt") <(awk '{print $2, $1}' "$T/code_other.txt") | grep '^[<>]' | awk '{print "  " $2}' | sort -u
      exit 1
    fi
    echo "pipeline code identical on box and Spark ($(wc -l < "$T/code_here.txt") files, fingerprint $(sha256sum "$T/code_here.txt" | cut -c1-12))"
  fi
  python3 scripts/ci_plan.py > "$T/plan.out"
  cat "$T/plan.out" >> "${GITHUB_OUTPUT:-/dev/null}"
  while IFS='=' read -r k v; do printf 'P_%s=%q\n' "$k" "$v"; done < "$T/plan.out" > "$PLAN"
  source "$PLAN"
  if [ -n "$P_train_warn" ] && [ "${ACK_OOM:-false}" != true ]; then echo "::error::$P_train_warn"; exit 1; fi
  if [ "$P_train" = true ] && [ -e "out/imp_$P_adapter_tag/adapter_config.json" ]; then
    echo "::error::out/imp_$P_adapter_tag already exists on $MACHINE; training would overwrite it. Pick a new tag (or untick train to test it)"; exit 1; fi
  if [ "$P_test" = true ] && [ "$P_train" != true ] && [ -n "$P_adapter_tag" ] && [ ! -e "out/imp_$P_adapter_tag/adapter_config.json" ]; then
    echo "::error::no adapter out/imp_$P_adapter_tag on $MACHINE to test"; exit 1; fi
  [ -z "$P_train_warn" ] || echo "::warning::$P_train_warn"
  todo="checks"; [ "$P_bank" = true ] && todo="$todo, trace bank + funnel"; [ "$P_train" = true ] && todo="$todo, train"
  [ "$P_test" = true ] && todo="$todo, test ($P_scorer) on $(for kv in $P_test_sets; do printf '%s ' "${kv%%=*}"; done)+ grade"
  [ "$MACHINE" = gpu-box ] && todo="$todo, status"
  echo "This job runs: $todo${P_model:+ · model $P_model}${P_adapter_tag:+ · adapter out/imp_$P_adapter_tag}"
  ;;
checks)
  bash scripts/ci_checks.sh "$([ "$MACHINE" = spark ] && echo spark || echo box)" "$SUMMARY"
  ;;
dataset)
  # Both machines must train on byte-identical data. CoT items are built ONCE, on Spark (trace generation needs vLLM),
  # from the quick v2.3 trace bank; the box copies the same file and both print its sha256.
  if [ "$P_train" != true ]; then echo "This run does not train: no training data needed."; exit 0; fi
  if [ -z "$P_items_file" ]; then
    npc=1000; seed=0; read -r -a XF <<< "${TRAIN_FLAGS:-}"   # report what the trainer will really use (flags override)
    for ((i = 0; i < ${#XF[@]}; i++)); do case "${XF[i]}" in --n-per-class) npc="${XF[i+1]}";; --seed) seed="${XF[i+1]}";; esac; done
    echo "Training data: PrimeVul train, answer-only, $npc per class, seed $seed: the same deterministic sampler on both machines."
    echo "**Training data** PrimeVul train, answer-only, $npc per class, seed $seed" >> "$SUMMARY"; exit 0
  fi
  case "$P_items_file" in results/k8/adv_train_items.json)   # round 8 stage 3a: untracked (benchmark code), sha256 pinned in acceptance/improve/k8_pins_3a.json
    k8a_verified || exit 1
    [ -s "$P_items_file" ] || { echo "::error::$P_items_file is missing on $MACHINE"; exit 1; }
    HAVE=$(sha256sum "$P_items_file" | cut -c1-64); WANT=$(k8a_pin "$P_items_file")
    [ -n "$WANT" ] && [ "$HAVE" = "$WANT" ] || { echo "::error::$P_items_file sha256 ${HAVE:0:16} does not match acceptance/improve/k8_pins_3a.json (${WANT:0:16})"; exit 1; }
    read -r N NV NS < <(python3 -c "
import json, sys; it = json.load(open(sys.argv[1]))['items']
print(len(it), sum(i.get('label') == 'VULNERABLE' for i in it), sum(i.get('label') == 'SAFE' for i in it))" "$P_items_file" 2>/dev/null || echo "? ? ?")
    printf 'BANK_BUILD=%q
' "adv_sft items=${HAVE:0:12}" >> "$PLAN"
    echo "Training data: $P_items_file  n=$N (VULNERABLE $NV, SAFE $NS)  sha256 ${HAVE:0:16} (pinned in k8_pins_3a.json)"
    echo "**Training data** \`$P_items_file\` · n=$N (VULNERABLE $NV, SAFE $NS) · sha256 \`${HAVE:0:16}\` (pinned in k8_pins_3a.json)" >> "$SUMMARY"
    exit 0 ;;
  esac
  case "$P_items_file" in results/vsp_*)   # VSP_SFT_R1_PREREG: built and gated on the box (check_vsp_items.py); sha256 pinned in the manifest
    [ -s "$P_items_file" ] || { echo "::error::$P_items_file is missing on $MACHINE"; exit 1; }
    read -r N NV NS < <(python3 -c "
import json, sys; it = json.load(open(sys.argv[1]))['items']
print(len(it), sum(i.get('label') == 'VULNERABLE' for i in it), sum(i.get('label') == 'SAFE' for i in it))" "$P_items_file")
    HAVE=$(sha256sum "$P_items_file" | cut -c1-64)
    WANT=$(python3 -c "import json, sys; print(json.load(open('data/DATA_MANIFEST.json'))['files'].get(sys.argv[1], {}).get('sha256', ''))" "$P_items_file")
    case "$P_items_file" in results/vsp_pilot_k5d_items.json|results/vsp_pilot_k5d_d3_items.json|results/vsp_sft_k5d_items.json)
      WANT=$(k5_pin "$P_items_file")   # round 5: untracked, pinned in acceptance/improve/k5_pins.json, not in DATA_MANIFEST.json
      [ -n "$WANT" ] || { echo "::error::$P_items_file has no pin in acceptance/improve/k5_pins.json"; exit 1; } ;;
    esac
    [ -n "$WANT" ] && [ "$HAVE" = "$WANT" ] || { echo "::error::$P_items_file sha256 ${HAVE:0:16} does not match the manifest (${WANT:0:16})"; exit 1; }
    printf 'BANK_BUILD=%q\n' "vsp_sft items=${HAVE:0:12}" >> "$PLAN"
    echo "Training data: $P_items_file  n=$N (VULNERABLE $NV, SAFE $NS)  sha256 ${HAVE:0:16} (manifest-pinned)"
    echo "**Training data** \`$P_items_file\` · n=$N (VULNERABLE $NV, SAFE $NS) · sha256 \`${HAVE:0:16}\` (manifest-pinned)" >> "$SUMMARY"
    exit 0 ;;
  esac
  case "$P_items_file" in results/st_*)   # amendment 3: self-training items from scripts/imp_st_round.sh (Spark only)
    [ -s "$P_items_file" ] || { echo "::error::$P_items_file is missing: run scripts/imp_st_round.sh for this category and round first"; exit 1; }
    read -r N NV NS < <(python3 -c "
import json, sys; it = json.load(open(sys.argv[1]))['items']
print(len(it), sum(i.get('label') == 'VULNERABLE' for i in it), sum(i.get('label') == 'SAFE' for i in it))" "$P_items_file")
    HAVE=$(sha256sum "$P_items_file" | cut -c1-64)
    [ "$NV" -ge 20 ] && [ "$NS" -ge 20 ] || { echo "::error::$P_items_file has $NV vulnerable / $NS safe items; addendum 3a needs >= 20 per class"; exit 1; }
    printf 'BANK_BUILD=%q
' "amendment3 items=${HAVE:0:12}" >> "$PLAN"
    python3 scripts/ci_data_hygiene.py --items "$P_items_file" || exit 1   # addendum 3g
    echo "Training data: $P_items_file  n=$N (VULNERABLE $NV, SAFE $NS)  sha256 ${HAVE:0:16}"
    echo "**Training data** \`$P_items_file\` · n=$N (VULNERABLE $NV, SAFE $NS) · sha256 \`${HAVE:0:16}\`" >> "$SUMMARY"
    exit 0 ;;
  esac
  FIX=$(cd scripts && python3 -c "import ci_plan as c; print(c.SC_FIX_EPOCH)")
  AMEND=$(cd scripts && python3 -c "import ci_plan as c; print(c.QUICK_BANK_AMENDMENT)")
  MARK=results/imp_cotq_BUILD_OK.json
  postfix() { [ -s "$1" ] && [ "$(stat -c %Y "$1")" -ge "$FIX" ]; }
  mark_ok() {   # marker: post-fix, stamped with the current bank amendment, and (when given) built from exactly these slices
    postfix "$1" && python3 - "$1" "$AMEND" "${2:-}" <<'PY'
import json, sys
m = json.load(open(sys.argv[1])); want = sys.argv[3].split()
sys.exit(0 if m.get("amendment") == sys.argv[2] and (not want or sorted(m.get("pieces", {})) == sorted(want)) else 1)
PY
  }
  echo "Bank make-up: $AMEND (acceptance/improve/$AMEND.md, sha256 $(sha256sum "acceptance/improve/$AMEND.md" 2>/dev/null | cut -c1-16))"
  if [ "$MACHINE" = spark ]; then
    claim_spark; exec 8>.spark_dataset.lock; echo "waiting for the dataset lock..."; flock 8
    PIECES="results/imp_bankq_g14.jsonl results/imp_bankq_g14_j2.jsonl"          # quick subset + J2 (amendment 1)
    [ -s results/imp_train_juliet3_items.json ] && PIECES="$PIECES results/imp_bankq_g14_j3.jsonl"   # + J3 (amendment 2)
    [ -s results/imp_train_sqli_items.json ] && PIECES="$PIECES results/imp_bankq_g14_q.jsonl"      # + Q (amendment 2)
    if mark_ok "$MARK" "$PIECES"; then
      echo "CoT items already built under $AMEND from: $PIECES ($(date -d @"$(stat -c %Y "$MARK")" '+%F %H:%M')): reusing"
    else
      mkdir -p results/invalid_v22      # pre-fix bank pieces and items are INVALID: kept, but moved out of the way
      for f in results/imp_bankq_g*.jsonl results/imp_trace_bank_quick.jsonl results/imp_trace_bank_quick_counts.json results/imp_cotq_*; do
        [ -e "$f" ] && ! postfix "$f" && mv "$f" results/invalid_v22/ && echo "moved pre-fix $f to results/invalid_v22/"
      done
      gen_slice() {   # out-file  generator-flags...   (same generator, schema, few-shot and k as the quick bank)
        local out=$1; shift
        postfix "$out" && { echo "slice $out: present"; return 0; }
        echo "generating slice $out ($*)"
        spark_env; export MEM_GB=56; wait_mem $((MEM_GB + 20)); take_gpu
        gdock '' scripts/imp_trace_bank.py --gen g14 --model Qwen/Qwen2.5-14B-Instruct "$@" --k 2 \
          --fewshot results/imp_fewshot_exemplars.json --gpu-util 0.40 --out "$out"
        flock -u 9; test -s "$out" || { echo "::error::slice $out was not written"; exit 1; }
      }
      if ! postfix results/imp_bankq_g14.jsonl && postfix results/imp_bank_v23_quick_g14.jsonl; then
        cp results/imp_bank_v23_quick_g14.jsonl results/imp_bankq_g14.jsonl; echo "slice results/imp_bankq_g14.jsonl: the finished v2.3 quick bank"
      fi
      gen_slice results/imp_bankq_g14.jsonl --pools J,J2 --subset quick
      gen_slice results/imp_bankq_g14_j2.jsonl --pools J2
      case "$PIECES" in *_j3.jsonl*) gen_slice results/imp_bankq_g14_j3.jsonl --pools J3 ;; esac
      case "$PIECES" in *_q.jsonl*) gen_slice results/imp_bankq_g14_q.jsonl --pools Q ;; esac
      python3 scripts/imp_bank_merge.py quick > /dev/null
      echo "execution check (X_strict) on the merged quick bank"
      docker run --rm --network none --memory 8g --pids-limit 512 --cpus 4 --cap-drop ALL --user "$(id -u):$(id -g)" -e HOME=/tmp \
        -e PYTHONPATH=/work/src -e IMP_JULIET=/work/imp_juliet -v "$PWD:/work" -w /work --entrypoint python3 imp-spark-beh:1 \
        scripts/imp_bank_strictx.py quick
      spark_env; gdock '' IMP_BANK=quick scripts/imp_build_cot_items.py
      python3 scripts/ci_bank_funnel.py results/imp_trace_bank_quick.jsonl --json results/imp_trace_bank_quick_funnel.json --md "$T/funnel.md" \
        && cat "$T/funnel.md" >> "$SUMMARY"
      python3 - "$MARK" "$AMEND" $PIECES <<'PY'
import glob, hashlib, json, sys, time
sha = lambda f: hashlib.sha256(open(f, "rb").read()).hexdigest()
items = {f: {"sha256": sha(f), "n": json.load(open(f))["n"]} for f in sorted(glob.glob("results/imp_cotq_*_items.json"))}
bank = "results/imp_trace_bank_quick.jsonl"
counts = json.load(open("results/imp_trace_bank_quick_counts.json"))
json.dump({"built": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "amendment": sys.argv[2], "pieces": {p: sha(p) for p in sys.argv[3:]},
           "bank": bank, "bank_sha256": sha(bank), "x_strict_traces": counts.get("x_strict_traces_total"),
           "items": items}, open(sys.argv[1], "w"), indent=1)
PY
    fi
  else
    # box: wait for Spark's build under the current amendment, then copy the identical file
    SPARK=$(cd scripts && python3 -c "import ci_pipeline as c; print(c.SPARK + ' ' + c.SPARK_REPO)"); SH="${SPARK%% *}"; SR="${SPARK#* }"
    for i in $(seq 1 240); do   # up to 8 h: Spark may be generating bank slices
      scp -q -p -o BatchMode=yes -o ConnectTimeout=10 "$SH:$SR/$MARK" "$T/mark.json" 2>/dev/null && mark_ok "$T/mark.json" && break
      [ "$i" -eq 240 ] && { echo "::error::Spark has not built the CoT items under $AMEND after 8 h; start the Spark run with the same data"; exit 1; }
      echo "waiting for Spark to build the CoT items under $AMEND (start the Spark run with the same data if it is not running)"; sleep 120
    done
    WANT=$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))['items'][sys.argv[2]]['sha256'])" "$T/mark.json" "$P_items_file")
    if [ ! -s "$P_items_file" ] || [ "$(sha256sum "$P_items_file" | cut -c1-64)" != "$WANT" ]; then
      mkdir -p results/invalid_v22
      [ -e "$P_items_file" ] && ! postfix "$P_items_file" && mv "$P_items_file" results/invalid_v22/ && echo "moved pre-fix $P_items_file to results/invalid_v22/"
      scp -q -o BatchMode=yes "$SH:$SR/$P_items_file" "$P_items_file"
    fi
    cp "$T/mark.json" "$MARK"
  fi
  postfix "$P_items_file" || { echo "::error::$P_items_file is missing or predates the schema v2.3 fix"; exit 1; }
  HAVE=$(sha256sum "$P_items_file" | cut -c1-64)
  WANT=$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))['items'][sys.argv[2]]['sha256'])" "$MARK" "$P_items_file")
  [ "$HAVE" = "$WANT" ] || { echo "::error::$P_items_file on $MACHINE does not match the Spark build (sha256 $HAVE vs $WANT)"; exit 1; }
  python3 scripts/ci_data_hygiene.py --items "$P_items_file" || exit 1   # addendum 3g: no label text in what this run trains on
  read -r N NV NS < <(python3 -c "
import json, sys; it = json.load(open(sys.argv[1]))['items']
print(len(it), sum(i.get('label') == 'VULNERABLE' for i in it), sum(i.get('label') == 'SAFE' for i in it))" "$P_items_file")
  echo "Training data: $P_items_file  n=$N (VULNERABLE $NV, SAFE $NS)  sha256 ${HAVE:0:16}  (identical on both machines)"
  echo "**Training data** \`$P_items_file\` · n=$N (VULNERABLE $NV, SAFE $NS) · sha256 \`${HAVE:0:16}\`" >> "$SUMMARY"
  [ "$N" -gt 0 ] || { echo "::error::$P_items_file has no items: this arm cannot be trained from the current bank"; exit 1; }
  if [ -n "${P_arm7_gate:-}" ]; then   # pre-registered gate for arm 7: enough execution-confirmed traces in THIS build
    XS=$(python3 -c "import json,sys; print(json.load(open(sys.argv[1])).get('x_strict_traces') or 0)" "$MARK")
    [ "$XS" -ge "$P_arm7_gate" ] || { echo "::error::arm 7 gate not met: $XS X_strict traces in this build, the pre-registered minimum is $P_arm7_gate"; exit 1; }
    echo "arm 7 gate met: $XS X_strict traces (>= $P_arm7_gate)"
  fi
  read -r BANKSHA BANKPIECES < <(python3 -c "import json,sys; m=json.load(open(sys.argv[1])); print(m['bank_sha256'][:12], '+'.join(p.split('_')[-1].replace('.jsonl','') for p in m.get('pieces', {})))" "$MARK")
  printf 'BANK_BUILD=%q\n' "$P_amendment bank=$BANKSHA pieces=$BANKPIECES" >> "$PLAN"
  echo "bank build: $P_amendment bank=$BANKSHA pieces=$BANKPIECES"
  minority=$(( NV < NS ? NV : NS ))
  [ $(( 100 * minority / N )) -ge 20 ] || echo "::warning::class balance is ${NV}/${NS} (VULNERABLE/SAFE): a model trained on this mostly learns the majority answer"
  ;;
bank)
  [ "$MACHINE" = spark ] || { echo "::error::the trace bank runs on Spark only"; exit 1; }
  spark_env; export MEM_GB=56; wait_mem $((MEM_GB + 20)); take_gpu
  OUT="results/imp_bank_${TAG}.jsonl"; read -r -a BF <<< "${BANK_FLAGS:-}"
  echo "generator: $P_model -> $OUT"
  gdock '' scripts/imp_trace_bank.py --model "$P_model" "${BF[@]}" --fewshot results/imp_fewshot_exemplars.json --gpu-util 0.40 --out "$OUT"
  test -s "$OUT" || { echo "::error::no traces written to $OUT"; exit 1; }
  echo "traces: $(wc -l < "$OUT")"
  ;;
funnel)
  python3 scripts/ci_bank_funnel.py "results/imp_bank_${TAG}.jsonl" --json "results/imp_bank_${TAG}_funnel.json" --md "$T/funnel.md"
  cat "$T/funnel.md" >> "$SUMMARY"
  mkdir -p "$GITHUB_WORKSPACE/artifacts"; cp "results/imp_bank_${TAG}_funnel.json" "$GITHUB_WORKSPACE/artifacts/"
  ;;
train)
  OUT="out/imp_$P_adapter_tag"; read -r -a XF <<< "${TRAIN_FLAGS:-}"
  read -r -a DF <<< "${P_data_flags:-}"
  if [ -n "$P_items_file" ]; then   # CoT arm: the pre-registered P60/P61 recipe (items come from the file; n-per-class unused)
    ARGS=(--base "$P_model" --out "$OUT" --dataset primevul --items-file "$P_items_file" --epochs 2 --lr 1e-4 --max-chars 4000 --seed 0 "${DF[@]}"
          --meta "ci run=$GITHUB_RUN_ID sha=$GITHUB_SHA machine=$MACHINE data=$DATA build=${BANK_BUILD:-}")
  else                              # answer-only: length-matched by default (--length-match comes from the data choice)
    ARGS=(--base "$P_model" --out "$OUT" --dataset primevul --n-per-class 1000 --epochs 2 --lr 1e-4 --seed 0 "${DF[@]}"
          --meta "ci run=$GITHUB_RUN_ID sha=$GITHUB_SHA machine=$MACHINE data=$DATA")
  fi
  echo "trainer sha256: $(sha256sum scripts/imp_train.py | cut -c1-16)  adapter: $OUT  data: ${DATA:-answer-only}  extra flags: ${XF[*]:-none}"
  if [ "$MACHINE" = spark ]; then   # torch only inside cyberdef-train:aarch64; admitted like the queue (job + 40 GB reserve)
    claim_spark; spark_env; export MEM_GB=$(need_gb train); echo "needs ${MEM_GB} GB (+40 reserve) for ${P_params_b:-?}B"
    wait_mem $((MEM_GB + 40)); take_gpu
    gdock '' scripts/imp_train.py "${ARGS[@]}" "${XF[@]}"
  else
    take_gpu; gpu_free_check; "$PY" scripts/imp_train.py "${ARGS[@]}" "${XF[@]}"
  fi
  # the CI recipe is 4-bit QLoRA on both machines: a silent fallback to bf16 would change the recipe, so it is refused
  MODE=$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))['flags'].get('mode'))" "${OUT}_imp_train_log.json" 2>/dev/null || echo missing)
  [ "$MODE" = 4bit ] || { echo "::error::training ran in mode '$MODE', not 4bit; the adapter is not accepted (CI recipe = 4-bit QLoRA)"; exit 1; }
  echo "training mode: $MODE"
  ;;
test)
  # every set of the plan; CoT arms are scored by generating the SC-CoT (vLLM) on Spark, whichever machine trained them
  RESULTS=""; local_lock=0
  for kv in $P_test_sets; do
    key=${kv%%=*}; cases=${kv#*=}
    test -s "$cases" || { echo "::error::test set $cases is missing on $MACHINE"; exit 1; }
    if [ "$cases" = results/m1_cases.json ]; then   # round 5: M1 is untracked; its sha256 is pinned in acceptance/improve/k5_pins.json
      MW=$(k5_pin "$cases"); MH=$(sha256sum "$cases" | cut -c1-64)
      [ -n "$MW" ] && [ "$MH" = "$MW" ] || { echo "::error::$cases sha256 ${MH:0:16} does not match acceptance/improve/k5_pins.json (${MW:0:16})"; exit 1; }
    fi
    case "$cases" in results/m1_dev_cases.json|results/m1_test_cases.json)   # round 7: untracked; sha256 pinned in acceptance/improve/k7_pins.json
      MW=$(k7_pin "$cases"); MH=$(sha256sum "$cases" | cut -c1-64)
      [ -n "$MW" ] && [ "$MH" = "$MW" ] || { echo "::error::$cases sha256 ${MH:0:16} does not match acceptance/improve/k7_pins.json (${MW:0:16})"; exit 1; } ;;
    esac
    case "$key" in x1advown|x1advforeign)   # round 8 stage 2a: base model only, advisory scorer, cases pinned in acceptance/improve/k8_pins.json, one result per set
      [ -z "$P_adapter_tag" ] || { echo "::error::$key is scored with a blank adapter tag (the base model; got '$P_adapter_tag')"; exit 1; }
      [ "$P_scorer" = advisory ] || { echo "::error::$key needs the advisory scorer (got '$P_scorer')"; exit 1; }
      [ "$P_model" = Qwen/Qwen3.8-27B ] || { echo "::error::$key is scored with Qwen/Qwen3.8-27B only (got '$P_model')"; exit 1; }
      for f in acceptance/improve/R8_STAGE2A_PREREG_2026-12-04.md acceptance/improve/k8_pins.json scripts/r8_adv_score.py scripts/imp_selective.py; do
        k7_committed_clean "$f" || { echo "::error::$f is not committed and unmodified (git tracked and clean vs HEAD, or in CI identical to the file at GITHUB_SHA)"; exit 1; }
      done
      MW=$(k8_pin "$cases"); MH=$(sha256sum "$cases" | cut -c1-64)
      [ -n "$MW" ] && [ "$MH" = "$MW" ] || { echo "::error::$cases sha256 ${MH:0:16} does not match acceptance/improve/k8_pins.json (${MW:0:16})"; exit 1; }
      found=$(ls results/ci_ev_*_"$key"*.json 2>/dev/null | head -1 || true)
      [ -z "$found" ] || { echo "::error::$found already exists: $key is scored once (exactly one result per set; a defect re-run needs the file moved aside by hand)"; exit 1; } ;;
    esac
    case "$key" in r8a3own|r8a3foreign)   # round 8 stage 3a: an adv_sft_s0/1/2 adapter, advisory scorer, cases pinned in acceptance/improve/k8_pins_3a.json, one result per (tag, set)
      case "$P_adapter_tag" in adv_sft_s0|adv_sft_s1|adv_sft_s2) ;; *) echo "::error::$key is scored with an adv_sft_s0 / s1 / s2 adapter tag (got '$P_adapter_tag')"; exit 1 ;; esac
      [ "$P_scorer" = advisory ] || { echo "::error::$key needs the advisory scorer (got '$P_scorer')"; exit 1; }
      [ "$P_model" = Qwen/Qwen3.8-27B ] || { echo "::error::$key is scored with Qwen/Qwen3.8-27B only (got '$P_model')"; exit 1; }
      k8a_verified || exit 1
      MW=$(k8a_pin "$cases"); MH=$(sha256sum "$cases" | cut -c1-64)
      [ -n "$MW" ] && [ "$MH" = "$MW" ] || { echo "::error::$cases sha256 ${MH:0:16} does not match acceptance/improve/k8_pins_3a.json (${MW:0:16})"; exit 1; }
      found=$(ls results/ci_ev_"$P_adapter_tag"_"$key"*.json 2>/dev/null | head -1 || true)
      [ -z "$found" ] || { echo "::error::$found already exists: $key is scored once per tag (exactly one result per (tag, set); a defect re-run needs the file moved aside by hand)"; exit 1; } ;;
    esac
    SFX=""   # an untrained base under the CoT scorer gets its own file name (17 Nov: the selective base overwrote it)
    if [ -z "$P_adapter_tag" ] && [ "$P_scorer" = cot ]; then SFX="-cot"; fi
    OUT="results/ci_ev_${P_adapter_tag:-$P_slug}${SFX}_${key}.json"
    case "$key" in m1test)   # round 7: the adapter read here is the pinned one (a blank tag is the base model: nothing to pin; m1dev trains it in this run)
      if [ -n "$P_adapter_tag" ]; then
        AH=$(sha256sum "out/imp_$P_adapter_tag/adapter_model.safetensors" 2>/dev/null | cut -c1-64 || true); AW=$(k7_adapter_pin "$P_adapter_tag" || true)
        DW=$(k7_decision_sha "$P_adapter_tag") || { echo "::error::results/k7/gate_decision.json exists but is not committed and unmodified (git tracked and clean vs HEAD, or in CI identical to the file at GITHUB_SHA): the adapter sha256 cannot be read from it"; exit 1; }
        # F1: the expected sha256 is the one the TRACKED K7 decision bound at decision time (carrier_adapter_sha256); the k7 pins (round-6 adapters only) are the fallback, and when both exist they must agree
        { [ -n "$AH" ] && { [ -n "$AW" ] || [ -n "$DW" ]; } && { [ -z "$AW" ] || [ "$AH" = "$AW" ]; } && { [ -z "$DW" ] || [ "$AH" = "$DW" ]; }; }           || { echo "::error::adapter out/imp_$P_adapter_tag sha256 ${AH:0:16} does not match the tracked K7 decision carrier_adapter_sha256 (${DW:0:16}) and acceptance/improve/k7_pins.json adapters (${AW:0:16}); both must agree where both exist"; exit 1; }
      fi ;;
    esac
    case "$key" in m1dev|m1test)   # one result per tag on M1 dev and test: a defect re-run needs the file moved aside by hand
      if [ -e "$OUT" ]; then echo "::error::$OUT already exists: $key is scored once per tag (a defect re-run needs the file moved aside by hand)"; exit 1; fi ;;
    esac
    echo "::group::test $key ($P_scorer) -> $OUT"
    if [ "$P_scorer" = cot ]; then
      if [ "$MACHINE" = spark ]; then
        cot_eval_here "$P_model" "$P_adapter_tag" "$cases" "$OUT"
      else
        read -r SH SR < <(cd scripts && python3 -c "import ci_pipeline as c; print(c.SPARK, c.SPARK_REPO)")
        if [ -n "$P_adapter_tag" ]; then   # the box's adapter goes to Spark under the same name; never over a different one
          mine=$(sha256sum "out/imp_$P_adapter_tag/adapter_model.safetensors" | cut -c1-64)
          theirs=$(ssh -o BatchMode=yes "$SH" "sha256sum $SR/out/imp_$P_adapter_tag/adapter_model.safetensors 2>/dev/null | cut -c1-64")
          if [ -z "$theirs" ]; then rsync -a "out/imp_$P_adapter_tag/" "$SH:$SR/out/imp_$P_adapter_tag/"; echo "adapter copied to Spark"
          elif [ "$theirs" != "$mine" ]; then echo "::error::Spark already has a different adapter named imp_$P_adapter_tag; use a new tag"; exit 1; fi
        fi
        ssh -o BatchMode=yes "$SH" "cd $SR && MACHINE=spark P_params_b='$P_params_b' GITHUB_RUN_ID='$GITHUB_RUN_ID' GITHUB_SHA='$GITHUB_SHA' TRAINED_ON=gpu-box bash scripts/ci_step.sh cot_eval '$P_model' '$P_adapter_tag' '$cases' '$OUT'"
        scp -q -p -o BatchMode=yes "$SH:$SR/$OUT" "$OUT"
        for k in $(seq 2 "$(cot_k "$cases")"); do scp -q -p -o BatchMode=yes "$SH:$SR/$(cot_out "$OUT" "$k")" "$(cot_out "$OUT" "$k")"; done
      fi
    else
      [ "$local_lock" = 1 ] || { take_gpu; gpu_free_check; local_lock=1; }
      if [ "$P_scorer" = selective ]; then
        AD=(); [ -n "$P_adapter_tag" ] && AD=(--adapter "out/imp_$P_adapter_tag")
        SEL=(scripts/imp_selective.py --model "$P_model" "${AD[@]}" --cases-file "$cases" --out "$OUT"
             --meta "ci test run=$GITHUB_RUN_ID sha=$GITHUB_SHA machine=$MACHINE")
        if [ "$MACHINE" = spark ]; then
          claim_spark; spark_env; export MEM_GB=$(need_gb test); echo "needs ${MEM_GB} GB (+10 margin) for ${P_params_b:-?}B in bf16"
          wait_mem $((MEM_GB + 10)); gdock '' "${SEL[@]}"
        else "$PY" "${SEL[@]}"; fi
      elif [ "$P_scorer" = advisory ] && { [ "$key" = r8a3own ] || [ "$key" = r8a3foreign ]; }; then   # round 8 stage 3a: the adapter on the advisory-conditioned X1 cases (scripts/r8_adv_score_3a.py)
        ADV3=(scripts/r8_adv_score_3a.py --model "$P_model" --adapter "out/imp_$P_adapter_tag" --cases-file "$cases" --out "$OUT" --meta "ci test run=$GITHUB_RUN_ID sha=$GITHUB_SHA machine=$MACHINE advisory=$key")
        if [ "$MACHINE" = spark ]; then
          claim_spark; spark_env; export MEM_GB=$(need_gb test); echo "needs ${MEM_GB} GB (+10 margin) for ${P_params_b:-?}B in bf16"
          wait_mem $((MEM_GB + 10)); gdock '' "${ADV3[@]}"
        else "$PY" "${ADV3[@]}"; fi
      elif [ "$P_scorer" = advisory ]; then   # round 8 stage 2a: the base model on the advisory-conditioned X1 cases (scripts/r8_adv_score.py; never imp_selective.py, never an adapter)
        case "$key" in x1advown|x1advforeign) ;; *) echo "::error::the advisory scorer is for x1advown / x1advforeign only (got $key)"; exit 1 ;; esac
        ADV=(scripts/r8_adv_score.py --model "$P_model" --cases-file "$cases" --out "$OUT" --meta "ci test run=$GITHUB_RUN_ID sha=$GITHUB_SHA machine=$MACHINE advisory=$key")
        if [ "$MACHINE" = spark ]; then
          claim_spark; spark_env; export MEM_GB=$(need_gb test); echo "needs ${MEM_GB} GB (+10 margin) for ${P_params_b:-?}B in bf16"
          wait_mem $((MEM_GB + 10)); gdock '' "${ADV[@]}"
        else "$PY" "${ADV[@]}"; fi
      else
        "$PY" scripts/imp_zs_probe.py --model "$P_model" --tag "$P_slug" --think medium --cases-file "$cases" --set "$key" \
          --out "$OUT" --num-predict 4096 --workers 4
      fi
    fi
    echo "::endgroup::"
    test -s "$OUT" || { echo "::error::no result written for $key"; exit 1; }
    RESULTS="$RESULTS $OUT"
    if [ "$P_scorer" = cot ]; then
      for k in $(seq 2 "$(cot_k "$cases")"); do
        x=$(cot_out "$OUT" "$k"); test -s "$x" || { echo "::error::no result written for $key decode $k"; exit 1; }; RESULTS="$RESULTS $x"
      done
    fi
    printf 'RESULTS=%q\n' "$RESULTS" > "$RES"
  done
  ;;
grade)
  # the pre-registered bar is fixed here on purpose: it is not a run-time knob. A NULL never fails; an integrity mismatch does.
  fails=0; { echo "### Results (bar 0.60, recomputed from per_case)"; echo; echo "| set | AUROC | n | verdict |"; echo "|---|---|---|---|"; } >> "$SUMMARY"
  for r in $RESULTS; do
    echo "== $r"; "$PY" scripts/ci_gate.py --result "$r" --bar 0.60 > "$T/gate.txt" 2>&1 || fails=$((fails + 1)); cat "$T/gate.txt"
    python3 - "$r" "$T/gate.txt" >> "$SUMMARY" <<'PY'
import json, re, sys
g = open(sys.argv[2]).read(); key = sys.argv[1].rsplit("_", 1)[-1].replace(".json", "")
a = re.search(r'"recomputed_auroc":\s*([0-9.]+|null)', g); n = re.search(r'"n":\s*(\d+)', g); v = re.search(r'"verdict":\s*"([^"]+)"', g)
print(f"| {key} | {a.group(1) if a else '?'} | {n.group(1) if n else '?'} | {v.group(1) if v else '?'} |")
PY
  done
  for r in $RESULTS; do   # per-class tables (CASTLE by bug family; J3 held-out by CWE, with length-only)
    case "$r" in *_castle.json|*_j3h.json|*_j3m.json|*_qh.json|*_j4m.json) python3 scripts/ci_per_class.py "$r" >> "$SUMMARY" || true ;; esac
  done
  [ "$fails" -eq 0 ]
  ;;
provenance)
  mkdir -p "$GITHUB_WORKSPACE/artifacts"
  IN="model=$P_model;machine=$MACHINE;adapter=$P_adapter_tag;data=${DATA:-answer-only};items=$P_items_file;flags=${TRAIN_FLAGS:-};sets=$P_test_sets;scorer=$P_scorer;build=${BANK_BUILD:-none}"
  # K7 (F1): the sha256 of the adapter this run trained or scored, recorded as inputs.adapter_sha256 (a full-file hash; ci_provenance.py's own hash is capped)
  if [ -n "$P_adapter_tag" ] && [ -f "out/imp_$P_adapter_tag/adapter_model.safetensors" ]; then
    IN="$IN;adapter_sha256=$(sha256sum "out/imp_$P_adapter_tag/adapter_model.safetensors" | cut -c1-64)"
  fi
  if [ "$P_train" = true ]; then
    "$PY" scripts/ci_provenance.py --kind train --out-tag "$P_adapter_tag" --lane "$MACHINE" --inputs "$IN" \
      --out "out/imp_${P_adapter_tag}_provenance.json" || echo "::warning::train provenance failed"
    # the ~330 MB adapter stays on this machine (its sha256 is in the provenance); only the small json records are uploaded
    cp out/imp_"${P_adapter_tag}"_*.json "$GITHUB_WORKSPACE/artifacts/" 2>/dev/null || true
  fi
  for r in ${RESULTS:-}; do
    [ -f "$r" ] || continue
    "$PY" scripts/ci_provenance.py --kind eval --lane "$MACHINE" --result "$r" --inputs "$IN" --out "$r.provenance.json" \
      || echo "::warning::test provenance failed for $r"
    cp "$r" "$r.provenance.json" "$GITHUB_WORKSPACE/artifacts/" 2>/dev/null || true
  done
  ;;
cot_eval)   # on Spark: cot_eval <model> <adapter-tag or ''> <cases-file> <out>  (also called over ssh by the box's test step)
  cot_eval_here "$2" "$3" "$4" "$5"
  ;;
status)
  LATEST=results/ci_status_latest.md
  if [ "$MACHINE" = gpu-box ]; then
    # the table needs the box's results, so it is computed here; a copy goes to Spark for the Spark job's status step
    "${CYBERDEF_PY:-$CYBERDEF_REPO/.venv/bin/python}" scripts/ci_pipeline.py --status --json "$T/status.json" --md "$T/status.md" > /dev/null
    cp "$T/status.md" "$LATEST"
    SPARK=$(cd scripts && python3 -c "import ci_pipeline as c; print(c.SPARK + ' ' + c.SPARK_REPO)" 2>/dev/null) || SPARK=""
    if [ -n "$SPARK" ]; then
      ssh -o BatchMode=yes -o ConnectTimeout=10 "${SPARK%% *}" "cat > ${SPARK#* }/$LATEST" < "$T/status.md" \
        && echo "status table copied to Spark" || echo "::warning::could not copy the status table to Spark"
    fi
  else
    # Spark cannot read the box's results: show the table the box computed last, with its age
    [ -s "$LATEST" ] || { echo "::notice title=pipeline status::no status table yet; it arrives with the next GPU run"; exit 0; }
    age=$(( ($(date +%s) - $(stat -c %Y "$LATEST")) / 60 ))
    { echo "> Computed on the box $age min ago ($(date -d @"$(stat -c %Y "$LATEST")" '+%Y-%m-%d %H:%M %Z')); Spark cannot read the box's results directly."; echo; } >> "$SUMMARY"
    cp "$LATEST" "$T/status.md"
    [ "$age" -le 360 ] || echo "::warning::the status table is $age min old; run a GPU job to refresh it"
  fi
  cat "$T/status.md" >> "$SUMMARY"
  head -3 "$T/status.md" | tail -1 | sed "s/^/::notice title=pipeline status::/"
  ;;
manifest)
  code_manifest
  ;;
*) echo "::error::unknown step $STEP"; exit 2 ;;
esac
