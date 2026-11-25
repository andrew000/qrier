# Дані `qrier-core`

## `bip39-english.txt`

Англійський список слів BIP-39 [Ref 73]: 2 048 слів, по одному на рядок, впорядковані, кінець рядка LF. На ньому стоїть відбиток `node_id` із дванадцяти слів (`src/fingerprint.rs`, ADR-0075; рішення власника 2026-11-10, ревізія 2026-11-25).

| Що | Значення |
| --- | --- |
| Джерело | <https://github.com/bitcoin/bips/blob/master/bip-0039/english.txt> |
| Звідки взято | `https://raw.githubusercontent.com/bitcoin/bips/master/bip-0039/english.txt`, 2026-11-10 |
| Ліцензія | MIT: «This BIP falls under the MIT License» (заголовок `bip-0039.mediawiki`, поле `License: MIT`) |
| Автори BIP-39 | Marek Palatinus, Pavol Rusnak, Aaron Voisine, Sean Bowe |
| SHA-256 | `2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda` |
| Розмір | 13 116 байтів, 2 048 рядків |

Перевірено під час додавання й тестом `wordlist_has_the_bip39_properties`:
- 2 048 різних слів, упорядкованих;
- кожне — від 3 до 8 малих латинських літер;
- перші чотири літери однозначно визначають слово (властивість, заявлена в BIP-39).

Файл не змінювати: відбитки, показані раніше, мусять збігатися. Інший словник (наприклад, український) — окремим рішенням і окремим файлом.
