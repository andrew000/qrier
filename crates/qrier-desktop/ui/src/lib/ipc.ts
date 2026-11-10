// Єдине місце виклику invoke і listen (docs/plan-ui.md, «Структура»). Фронтенд не бачить ключів і шляхів:
// діалоги файлів відкриває Rust. PIN передається лише аргументом команди й ніде не зберігається.

import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type {
  AppState,
  CardPreview,
  Contact,
  CoreEvent,
  Failure,
  HistoryEntry,
  Nearby,
  Progress,
  Sent,
  Status,
} from "./types";

export const api = {
  state: () => invoke<AppState>("profile_state"),
  createProfile: (pin: string, sizeMib: number, insecureFile: boolean) =>
    invoke<void>("create_profile", { pin, sizeMib, insecureFile }),
  unlock: (pin: string) => invoke<void>("unlock", { pin }),
  lock: () => invoke<void>("lock"),
  nuke: () => invoke<void>("nuke"),
  addPin: (kind: "duress" | "nuke", normalPin: string, newPin: string) =>
    invoke<void>("add_pin", { kind, normalPin, newPin }),
  exportMyCard: (days: number) => invoke<boolean>("export_my_card", { days }),
  inspectCard: () => invoke<CardPreview | null>("inspect_card"),
  addContact: (token: number, mutual: boolean, verified: boolean, label: string) =>
    invoke<string>("add_contact", { token, mutual, verified, label }),
  contacts: () => invoke<Contact[]>("contacts"),
  setLabel: (node: string, label: string) => invoke<void>("set_label", { node, label }),
  verify: (node: string) => invoke<void>("verify", { node }),
  myFingerprint: () => invoke<string[]>("my_fingerprint"),
  conversation: (node: string) => invoke<HistoryEntry[]>("conversation", { node }),
  send: (node: string, text: string) => invoke<Sent>("send", { node, text }),
  setPresence: (passive: boolean) => invoke<void>("set_presence", { passive }),
  status: () => invoke<Status>("status"),
  nearby: () => invoke<Nearby>("nearby"),
};

export function onCoreEvent(handler: (event: CoreEvent) => void): Promise<UnlistenFn> {
  return listen<CoreEvent>("core-event", (event) => handler(event.payload));
}

export function onCreateProgress(handler: (progress: Progress) => void): Promise<UnlistenFn> {
  return listen<Progress>("create-progress", (event) => handler(event.payload));
}

/** Текст помилки команди для людини. */
export function failureText(error: unknown): string {
  if (typeof error === "object" && error !== null && "message" in error) {
    return String((error as Failure).message);
  }
  return String(error);
}
