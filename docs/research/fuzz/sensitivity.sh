#!/usr/bin/env bash
# Чутливість bundle-цілей: у копії коду вноситься по одній ваді, яку має виявити кожна ціль.
# Робочий каталог і його target не змінюються (AGENTS.md §8).
# Запуск у контейнері з кореня репозиторію:
#   docker compose run --rm -T dev bash docs/research/fuzz/sensitivity.sh > docs/research/data/fuzz-sensitivity-qrier-bundle.txt
#
# Формат рядка результату: ціль|вада|секунд до падіння або межа|результат
set -u

NIGHTLY=nightly-2026-11-01
LIMIT=300
COPY="$(mktemp -d)"
export CARGO_TARGET_DIR="$COPY/target"

prepare() {
    rm -rf "$COPY/work"
    mkdir -p "$COPY/work"
    git -c safe.directory='*' ls-files -z | xargs -0 cp --parents -t "$COPY/work"
}

try() {
    local target=$1 name=$2 file=$3 expr=$4 start end code
    prepare
    (cd "$COPY/work" && perl -0pi -e "$expr" "$file")
    if cmp -s "$file" "$COPY/work/$file"; then
        echo "$target|$name|0|мутацію не застосовано"
        return
    fi
    start=$SECONDS
    (cd "$COPY/work" && cargo +"$NIGHTLY" fuzz run "$target" -- -max_total_time="$LIMIT") > "$COPY/log" 2>&1
    code=$?
    end=$SECONDS
    if [ "$code" -ne 0 ]; then
        echo "$target|$name|$((end - start))|виявлено: $(grep -m1 -E "panicked at|ERROR: libFuzzer|ERROR: AddressSanitizer" "$COPY/log" | cut -c1-120)"
    else
        echo "$target|$name|$LIMIT|не виявлено"
    fi
}

echo "# commit=$(git -c safe.directory='*' rev-parse HEAD) rustc=$(rustc +"$NIGHTLY" --version)"
echo "# межа $LIMIT с, час містить збірку копії; ціль|вада|секунд|результат"

try bundle_parse "bundle_id не перевіряється" crates/qrier-bundle/src/bundle.rs \
    's/if id_of\(&header, payload\) != header\.bundle_id \{/if false {/'
try bundle_parse "hops входить до bundle_id" crates/qrier-bundle/src/bundle.rs \
    's/\*derive_key\(CONTEXT_ID, &\[&header\.aad\(\), &header\.pow, payload\]\)/*derive_key(CONTEXT_ID, \&[\&header.aad(), \&header.pow, \&[header.hops], payload])/'
try bundle_envelope "доповнення не перевіряється" crates/qrier-bundle/src/padding.rs \
    's/if padding\.iter\(\)\.any\(\|byte\| \*byte != 0\) \{/if false {/'
try bundle_envelope "форма фрагмента не перевіряється" crates/qrier-bundle/src/envelope.rs \
    's/ChunkInfo::check_shape\(index, file_len, hashes\.len\(\), data\.len\(\)\)\?;//'
try bundle_chunk "push не звіряє file_len із begin (72de5bd)" crates/qrier-bundle/src/chunk.rs \
    's/if info\.file_len != file\.file_len \{/if false {/'
try bundle_chunk "push не перевіряє фрагмент" crates/qrier-bundle/src/chunk.rs \
    's/info\.verify\(data\)\?;\n\s+if file\.chunks/if file.chunks/'
try bundle_frame "завершений потік не запам'ятовується" crates/qrier-bundle/src/frame.rs \
    's/self\.remember\(frame\.stream_id\);//'
try bundle_frame "потік завершується без усіх кадрів" crates/qrier-bundle/src/frame.rs \
    's/\.is_some_and\(\|last\| self\.frames\.len\(\) == usize::from\(last\) \+ 1\)/.is_some()/'
try bundle_parse "from_bundle приймає ненульовий pow" crates/qrier-bundle/src/ack.rs \
    's/\n\s+\|\| bundle\.pow\(\) != &\[0u8; 8\]//'
try bundle_chunk "повторний begin приймає іншу довжину" crates/qrier-bundle/src/chunk.rs \
    's/existing\.file_len == file_len/existing.file_len == existing.file_len/'
try bundle_frame "межа довжини потоку не перевіряється" crates/qrier-bundle/src/frame.rs \
    's/if bytes > MAX_STREAM_LEN \{\n\s+return Err\(BundleError::TooLarge\);\n\s+\}//'
