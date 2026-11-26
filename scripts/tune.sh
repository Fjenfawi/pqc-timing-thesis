#!/bin/bash
# Run before every measurement session
sudo cpupower frequency-set -g performance >/dev/null
[ -f /sys/devices/system/cpu/intel_pstate/no_turbo ] && echo 1 | sudo tee /sys/devices/system/cpu/intel_pstate/no_turbo >/dev/null
[ -f /sys/devices/system/cpu/cpufreq/boost ] && echo 0 | sudo tee /sys/devices/system/cpu/cpufreq/boost >/dev/null
for f in /sys/devices/system/cpu/cpufreq/policy*/boost; do [ -f "$f" ] && echo 0 | sudo tee "$f" >/dev/null 2>&1; done
echo "Governor: $(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor)"
echo "Turbo off (intel): $(cat /sys/devices/system/cpu/intel_pstate/no_turbo 2>/dev/null || echo n/a)"
echo "Boost (other):     $(cat /sys/devices/system/cpu/cpufreq/boost 2>/dev/null || echo n/a)"
echo "Isolated core:     $(cat /sys/devices/system/cpu/isolated)"
echo "SMT active:        $(cat /sys/devices/system/cpu/smt/active)"
