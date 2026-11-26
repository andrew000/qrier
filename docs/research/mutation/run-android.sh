#!/usr/bin/env bash
# Мутаційна перевірка Kotlin-коду застосунку Android (методика — docs/research/mutation-testing.md, розділ
# «Kotlin»). Запуск у контейнері android: docker compose run --rm android just mutation-android [файл результату]
#
# Кожна мутація застосовується до копії android/ у /tmp, робоче дерево не зачіпається (AGENTS.md §8). Кеш Gradle —
# той самий том, що й у збірок (лише читання залежностей, --offline). Тести обирає сама мутація: лише ті класи,
# що стосуються мутованого файла, — повний прогін Robolectric займає кілька хвилин.
# Формат рядка результату: індекс|модуль|стан|мутація|тести
#   caught     хоча б один обраний тест упав
#   survived   усі обрані тести пройшли
#   nocompile  мутація не збирається (дефект цього списку)
#   notapplied шаблон не знайшов код (дефект цього списку)
set -u

OUT="${1:-docs/research/data/mutation-android.txt}"
ONLY="${MUTATION_ONLY:-.}"
ROOT="$(pwd)"
WORK=/tmp/qrier-mutation-android
COMMIT="$(git -c safe.directory='*' rev-parse HEAD 2>/dev/null || echo unknown)"
DIRTY="$(git -c safe.directory='*' status --porcelain -- android 2>/dev/null | wc -l)"
LIB="$(cat "$ROOT/android/app/build/qrier/host-lib-dir" 2>/dev/null || true)"
if [ -z "$LIB" ]; then
    echo "немає android/app/build/qrier/host-lib-dir: спершу just android-check" >&2
    exit 2
fi

rm -rf "$WORK"
mkdir -p "$WORK"
# Копія без виходів Gradle, крім нативної частини й ліцензій (build/qrier), які збирає just android-check.
tar -C "$ROOT" --exclude='android/app/build/intermediates' --exclude='android/app/build/tmp' \
    --exclude='android/app/build/outputs' --exclude='android/app/build/reports' \
    --exclude='android/app/build/test-results' --exclude='android/.gradle' --exclude='android/build' \
    -cf - android | tar -C "$WORK" -xf -
SRC="$WORK/android/app/src/main/kotlin/io/github/qrier_dev/qrier"

mkdir -p "$(dirname "$OUT")"
{
    echo "# commit $COMMIT, змінених файлів android/: $DIRTY, $(date -u +%FT%TZ)"
    echo "# індекс|модуль|стан|мутація|тести"
} > "$OUT"

# Прогрів: збірка без мутацій і ті самі тести мають пройти, інакше результат нічого не означає.
gradle_tests() {
    local args=()
    for t in "$@"; do args+=(--tests "$t"); done
    (cd "$WORK/android" && gradle --offline --console=plain -q :app:testDebugUnitTest "${args[@]}" -PqrierLib="$LIB") > "$WORK/last.log" 2>&1
}

INDEX=0
mut() {
    local module="$1" file="$2" name="$3" expr="$4"
    shift 4
    INDEX=$((INDEX + 1))
    if ! [[ "$module|$name" =~ $ONLY ]]; then
        return
    fi
    local path="$SRC/$file"
    cp "$path" "$WORK/pristine"
    perl -0pi -e "$expr" "$path"
    local state
    if cmp -s "$path" "$WORK/pristine"; then
        state=notapplied
    elif gradle_tests "$@"; then
        state=survived
    elif grep -q "compileDebugKotlin FAILED\|compileDebugUnitTestKotlin FAILED\|^e: " "$WORK/last.log"; then
        state=nocompile
    else
        state=caught
    fi
    cp "$WORK/pristine" "$path"
    echo "$INDEX|$module|$state|$name|$*" | tee -a "$OUT"
}

if ! gradle_tests '*BackGestureTest' '*KeyboardBackTest'; then
    echo "прогрів не пройшов: тести падають і без мутацій" >&2
    tail -30 "$WORK/last.log" >&2
    exit 1
fi

NAV="ui/Navigation.kt"
GESTURE='*BackGestureTest'
KEYS='*KeyboardBackTest'

# --- Гілка android-back (знахідки №14, №17–№20, ADR-0095, уточнення 2026-11-19).
mut nav $NAV "шар — не глибина в стеку" 's/val layer = \(depth\[targetState\] \?: 0\)\.toFloat\(\)/val layer = 0f/' "$GESTURE"
mut nav $NAV "шар за напрямком, як до виправлення" 's/slide\(forward = \(depth\[targetState\] \?: 0\) >= \(depth\[initialState\] \?: 0\), layer = layer\)/slide(forward = (depth[targetState] ?: 0) >= (depth[initialState] ?: 0), layer = if ((depth[targetState] ?: 0) >= (depth[initialState] ?: 0)) 1f else -1f)/' "$GESTURE"
mut nav $NAV "обробник вимикається на час дії" 's/PredictiveBackHandler\(enabled = gesturing \|\| pops \|\| steps \|\| moving \|\| locked\)/PredictiveBackHandler(enabled = gesturing || pops || steps)/' "$KEYS"
mut nav $NAV "крок майстра не повертається" 's/            if \(step\) onBack\(\)\n            return\@PredictiveBackHandler/            return\@PredictiveBackHandler/' "$GESTURE"
mut nav $NAV "скасування повертає стрибком" 's/while \(left > 0f && latest == from\)/while (false)/' "$GESTURE"
mut nav $NAV "повернення не зупиняється, коли екран змінився" 's/while \(left > 0f && latest == from\)/while (left > 0f)/; s/if \(latest == from\) state\.seekTo\(left\)/state.seekTo(left)/; s/if \(latest == from\) state\.snapTo\(from\)/state.snapTo(from)/' "$GESTURE"
mut nav $NAV "жест рухає й після зміни екрана" 's/if \(!reduced && latest == from\) state\.seekTo\(event\.progress, previous\)/if (!reduced) state.seekTo(event.progress, previous)/' "$GESTURE"
mut nav $NAV "завершення знімає й після зміни екрана" 's/            if \(latest == from\) \{\n                onBack\(\)/            if (true) {\n                onBack()/' "$GESTURE"
mut nav $NAV "щит лишається після повернення" 's/if \(returning\[0\] === me\) \{/if (false) {/' "$GESTURE"
mut nav $NAV "поглинутий жест не повертає екрана" 's/                if \(latest == from\) \{\n                    journal\?\.note \{ "commit swallowed/                if (false) {\n                    journal?.note { "commit swallowed/' "$GESTURE"
mut nav $NAV "новий жест не перериває повернення" 's/        returning\[0\]\?\.cancelAndJoin\(\)\n//' "$GESTURE"
mut nav $NAV "журнал не очищується на заміні стека" 's/            journal\?\.clear\(\)\n//' "$GESTURE"
mut nav $NAV "журнал бачить node_id" 's/fun one\(screen: Screen\) = "\$\{name\(screen\)\}/fun one(screen: Screen) = "\${screen}/' "$GESTURE"
mut nav $NAV "щит не лежить під час повернення" 's/if \(!settled \|\| locked\) \{/if (locked) {/' "$GESTURE" '*InputRaceTest'

mut nav $NAV "новий жест не дає усталитися переходу" 's/            state\.snapTo\(from\)\n            repeat\(2\) \{ withFrameNanos \{ \} \}/            state.snapTo(from)/' "$GESTURE"
mut nav $NAV "новий жест не чекає зупинки повернення" 's/returning\[0\]\?\.cancelAndJoin\(\)/returning[0]?.cancel()/' "$GESTURE"

# --- Гілка change-pin (ADR-0101).
MODEL="ui/AppModel.kt"
mut model $MODEL "зміна PIN як PIN стирання" 's/setPin\(if \(flow\.kind == PinFlowKind\.CHANGE\) PinKind\.OWN else PinKind\.NUKE, current, new, repeat\)/setPin(PinKind.NUKE, current, new, repeat)/' '*TwinsTest'
mut model $MODEL "майстер зміни PIN не відкривається" 's/            Screen\.ChangePin -> PinFlow\(PinFlowKind\.CHANGE\)\n//' '*TwinsTest'

# --- Гілка system-hygiene (ADR-0100).
# Одноразові картки (ADR-0102): без звірки слів картка не додається.
SCREENS="ui/Screens.kt"
mut cards $SCREENS "додати без звірки" 's/enabled = !preview\.expired && verified && !state\.busy,/enabled = !preview.expired \&\& !state.busy,/' '*AddContactTest'

# Відбиток із дванадцяти слів (ADR-0075, 2026-11-25): відбиток запиту рахується лише при відкритті.
mut model $MODEL "відбиток запиту не просять" 's/if \(requests\.any \{ it\.nodeId == screen\.node && it\.fingerprint\.isEmpty\(\) \}\) \{/if (false) {/' '*AppModelTest'

HYG="ui/Hygiene.kt"
mut hygiene $HYG "клавіатура вчиться" 's/info\.imeOptions = info\.imeOptions or EditorInfo\.IME_FLAG_NO_PERSONALIZED_LEARNING/info.imeOptions = info.imeOptions/' '*HygieneTest'
mut hygiene $HYG "буфер без позначки чутливого" 's/        clip\.description\.extras = PersistableBundle\(\)\.apply \{ putBoolean\(EXTRA_IS_SENSITIVE, true\) \}\n//' '*HygieneTest'
mut hygiene $HYG "буфер не прибирається" 's/    if \(digestOf\(clip\) == digest\) manager\.clearPrimaryClip\(\)/    if (false) manager.clearPrimaryClip()/' '*HygieneTest'
mut hygiene $HYG "прибирається й чужий запис" 's/    if \(digestOf\(clip\) == digest\) manager\.clearPrimaryClip\(\)/    manager.clearPrimaryClip()/' '*HygieneTest'
mut hygiene $HYG "фон не відкладає прибирання" 's/if \(!clearIfOurs\(manager, digest\)\) PendingClear\.digest = digest/clearIfOurs(manager, digest)/' '*HygieneTest'
mut hygiene $HYG "автозаповнення бачить вікно" 's/view\.importantForAutofill = View\.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS/view.importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_AUTO/' '*HygieneTest'
mut hygiene $HYG "поля копіюють повз наш буфер" 's/CompositionLocalProvider\(LocalClipboard provides clipboard, content = content\)/CompositionLocalProvider(LocalClipboard provides listOf(platform, clipboard)[0], content = content)/' '*HygieneTest'

echo "# готово: $INDEX мутацій у списку" >> "$OUT"
