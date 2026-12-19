#!/bin/bash
export LC_ALL=C

LOG_FILE="/var/log/checker/miner_checker.log"
TIMESTAMP=$(date "+%Y-%m-%d %H:%M:%S")

# 1. Проверка наличия процесса с именем miner
MINER_PROC=$(ps -eo comm | grep -w "miner" | head -n 1)

if [ -n "$MINER_PROC" ]; then
    echo "[$TIMESTAMP] ВНИМАНИЕ! Обнаружен майнер $MINER_PROC!" >> "$LOG_FILE"
else
    echo "[$TIMESTAMP] майнер не обнаружен" >> "$LOG_FILE"
fi

# 2. Задача со звёздочкой: поиск процессов с нагрузкой CPU > 50%
ps -eo comm,%cpu --no-headers | awk '$2 > 50.0 {print $1, $2}' | while read proc cpu; do
    echo "[$TIMESTAMP] ВНИМАНИЕ! Процесс $proc потребляет CPU: ${cpu}%" >> "$LOG_FILE"
done
