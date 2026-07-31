#!/usr/bin/env bats
# bats file_tags=suite:policy

load ../../test_helper.bash

@test "[POLICY-ONLY] enable=process-inspection includes narrow host inspection grants" {
  local profile
  profile="$(safehouse_profile --enable=process-inspection)"

  sft_assert_includes_source "$profile" "55-integrations-optional/process-inspection.sb"
  sft_assert_contains "$profile" '(literal "/bin/ps")'
  sft_assert_contains "$profile" '(literal "/usr/bin/top")'
  sft_assert_contains "$profile" '(with no-sandbox)'
  sft_assert_contains "$profile" '(allow process-info-listpids)'
  sft_assert_contains "$profile" '(allow process-info-codesignature)'
  sft_assert_contains "$profile" '(allow process-info-rusage)'
  sft_assert_contains "$profile" '(allow mach-task-read mach-task-name'
  sft_assert_contains "$profile" '(sysctl-name "vm.self_region_page_size")'
  sft_assert_contains "$profile" '(sysctl-name "vm.self_region_footprint")'
  sft_assert_contains "$profile" '(fsctl-command APFSIOC_GET_PURGEABLE_FILE_FLAGS)'
  sft_assert_not_contains "$profile" '(allow signal)'
  sft_assert_not_contains "$profile" '(allow mach-priv-task-port)'
}

@test "[EXECUTION] ps and top stay denied by default and work with enable=process-inspection" {
  local target_pid ps_output top_output

  /bin/ps -p "$$" -o pid= >/dev/null 2>&1 || skip "ps precheck failed outside sandbox"
  /usr/bin/top -l 1 -pid "$$" -stats pid,command,cpu,mem >/dev/null 2>&1 || skip "top precheck failed outside sandbox"

  /bin/sleep 60 &
  target_pid=$!
  safehouse_denied -- /bin/ps -p "$target_pid" -o pid=
  safehouse_denied -- /usr/bin/top -l 1 -pid "$target_pid" -stats pid,command,cpu,mem

  ps_output="$(safehouse_ok --enable=process-inspection -- /bin/ps -p "$target_pid" -o pid=)"
  top_output="$(safehouse_ok --enable=process-inspection -- /usr/bin/top -l 1 -pid "$target_pid" -stats pid,command,cpu,mem)"

  sft_assert_contains "$ps_output" "$target_pid"
  sft_assert_contains "$top_output" "$target_pid"

  /bin/kill "$target_pid" >/dev/null 2>&1 || true
  wait "$target_pid" 2>/dev/null || true
}

@test "[EXECUTION] footprint stays denied by default and inspects a host process with enable=process-inspection" {
  local target_pid footprint_output allowed_json denied_json

  /usr/bin/footprint -p "$$" >/dev/null 2>&1 || skip "footprint precheck failed outside sandbox"

  /bin/sleep 60 &
  target_pid=$!
  allowed_json="${SAFEHOUSE_WORKSPACE}/footprint.json"
  denied_json="${SAFEHOUSE_EXTERNAL_ROOT}/footprint.json"

  safehouse_denied -- /usr/bin/footprint -p "$target_pid"

  footprint_output="$(safehouse_ok --enable=process-inspection -- /usr/bin/footprint -p "$target_pid" --json "$allowed_json")"
  sft_assert_contains "$footprint_output" "Summary Footprint:"
  sft_assert_file_exists "$allowed_json"

  safehouse_denied --enable=process-inspection -- /usr/bin/footprint -p "$target_pid" --json "$denied_json"
  [ ! -e "$denied_json" ]

  /bin/kill "$target_pid" >/dev/null 2>&1 || true
  wait "$target_pid" 2>/dev/null || true
}
