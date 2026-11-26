#!/bin/bash
# Run before every measurement session
sudo cpupower frequency-set -g performance >/dev/null
[ -f /sys/devices/system/cpu/intel_pstate/no_turbo ] && echo 1 | sudo tee /sys/devices/system/cpu/intel_pstate/no_turbo >/dev/null
[ -f /sys/devices/system/cpu/cpufreq/boost ] && echo 0 | sudo tee /sys/devices/system/cpu/cpufreq/boost >/dev/null 2>&1
for f in /sys/devices/system/cpu/cpufreq/policy*/boost; do [ -f "$f" ] && echo 0 | sudo tee "$f" >/dev/null 2>&1; done
echo "Governor: $(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor)"
echo "Turbo off (intel): $(cat /sys/devices/system/cpu/intel_pstate/no_turbo 2>/dev/null || echo n/a)"
echo "Isolated core:     $(cat /sys/devices/system/cpu/isolated)"
echo "SMT active:        $(cat /sys/devices/system/cpu/smt/active)"
# measure the real clock of core 7 with hardware counters (busy loop for 1 s)
taskset -c 7 timeout 2 sh -c 'while :; do :; done' &
C=$(sudo perf stat -x, -e cycles -C 7 -- sleep 1 2>&1 >/dev/null | cut -d, -f1)
wait
echo "Core 7 clock:      $(awk -v c="$C" 'BEGIN{printf "%.2f GHz", c/1e9}')"
