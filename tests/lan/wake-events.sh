#!/usr/bin/env bash
# Замір для wake lock застосунку Android (android-lan, доповнення власника 2026-11-19): скільки разів за годину
# спрацьовує подія «вузли поруч» у сталій парі вузлів і скільки секунд за годину тримався б wake lock на 60 с.
# Подію «вузли поруч» місток подає на ті самі події ядра, які qrier-cli пише рядками `seen`, `gone`,
# `meeting`, `connect … failed`, `large deferred` (qrier-ffi/src/nearby.rs, Projection::apply).
#
# Запуск на хості (керує Docker): just lan-wake [секунд, типово 1800]
# Два вузли alice і bob у мережі lan, remeet — типовий для застосунку (900 с), по одному повідомленню в кожен бік.
# Результат — docs/research/data/android-wake-events.txt: на кожен вузол кількість подій, кількість вмикань
# wake lock (подія, коли lock не тримається), секунди з lock і частка часу, перераховані на годину.
set -euo pipefail
seconds="${1:-1800}"
out=docs/research/data/android-wake-events.txt
export MSYS_NO_PATHCONV=1

docker compose --profile lan down
docker compose run --rm dev cargo build --locked -p qrier-cli --features test-support
docker compose --profile lan run --rm lan-a bash tests/lan/prepare.sh
stamp='while IFS= read -r l; do printf "%s %s\n" "$(date +%s)" "$l"; done'
for who in "a alice 111111" "b bob 222222"; do
    set -- $who
    docker compose --profile lan run -d --name "qrier-wake-$1" -e LAN_SECONDS="$seconds" -e LAN_REMEET=900 "lan-$1" \
        bash -c "bash tests/lan/node.sh $2 $3 | $stamp > /lan/wake-$2.log"
done
docker wait qrier-wake-a qrier-wake-b
docker rm qrier-wake-a qrier-wake-b > /dev/null

commit=$(git rev-parse --short HEAD)
docker compose --profile lan run --rm lan-a bash -c '
    for name in alice bob; do
        awk -v name="$name" -v seconds="'"$seconds"'" -v hold=60 '"'"'
            $2 == "seen" || $2 == "gone" || $2 == "meeting" || ($2 == "connect" && $4 == "failed") || ($2 == "large" && $3 == "deferred") {
                t = $1
                if (first == "") first = t
                events++
                if (t >= until) { starts++; held += hold; until = t + hold }
                else { held += t + hold - until; until = t + hold }
            }
            END {
                scale = 3600 / seconds
                printf "%s: подій %d за %d с; вмикань wake lock %d; з lock %d с; на годину: подій %.1f, вмикань %.1f, з lock %.0f с (%.1f %%)\n",
                    name, events, seconds, starts, held, events * scale, starts * scale, held * scale, held * scale / 36
            }
        '"'"' "/lan/wake-$name.log"
    done' | { echo "# commit=$commit seconds=$seconds remeet=900 hold=60"; cat; } | tee "$out"
