// Відображення статусів і форматування (ADR-0079). Чисті функції: перевіряє vitest.

import type { Contact, SentStatus } from "./types";

export const STATUS_TEXT: Record<SentStatus, string> = {
  Queued: "у черзі",
  WithCouriers: "у кур’єрів",
  Delivered: "доставлено",
  Expired: "строк минув",
};

export const STATUS_HINT: Record<SentStatus, string> = {
  Queued: "Жодної копії ще не передано іншому вузлу.",
  WithCouriers:
    "Копія залишила пристрій: її прийняв інший вузол. Це не означає, що вона вже ближче до адресата.",
  Delivered: "Адресат підтвердив отримання.",
  Expired: "За 7 діб підтвердження не прийшло; повідомлення більше не передається.",
};

/** Порядок статусів: новий статус із події не повертає старіший. */
const RANK: Record<SentStatus, number> = { Queued: 0, WithCouriers: 1, Expired: 2, Delivered: 3 };

export function laterStatus(current: SentStatus, next: SentStatus): SentStatus {
  return RANK[next] > RANK[current] ? next : current;
}

/** Довжина тексту в байтах UTF-8: ліміт ядра рахує байти, а не символи. */
export function utf8Length(text: string): number {
  return new TextEncoder().encode(text).length;
}

export function formatBytes(bytes: number): string {
  const units = ["Б", "КіБ", "МіБ", "ГіБ"];
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  const rounded = unit === 0 || value >= 10 ? Math.round(value) : Math.round(value * 10) / 10;
  return `${rounded} ${units[unit]}`;
}

export function formatTime(unixSeconds: number): string {
  return new Date(unixSeconds * 1000).toLocaleString("uk-UA");
}

/** Відбиток: шість слів, по три в рядку для читання вголос. */
export function fingerprintLines(words: string[]): string[] {
  return [words.slice(0, 3).join(" "), words.slice(3).join(" ")];
}

/** Назва контакта в списку: мітка, а без неї — перші два слова відбитка (відповідь власника 4). */
export function contactName(contact: Contact): string {
  return contact.label ?? contact.fingerprint.slice(0, 2).join(" ");
}
