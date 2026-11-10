// Типи DTO з crates/qrier-desktop/src/dto.rs. Змінювати лише разом із Rust: svelte-check ловить розбіжність
// полів у місцях використання.

export type Phase = "NoProfile" | "Locked" | "Unlocked";
export type Keystore = "Dpapi" | "SecretService" | "InsecureFile" | "Unavailable";

export interface AppState {
  phase: Phase;
  keystore: Keystore;
  keystoreNote: string | null;
  minPinLen: number;
  maxTextBytes: number;
  maxLabelChars: number;
}

export interface CardPreview {
  token: number;
  nodeId: string;
  fingerprint: string[];
  expiresAt: number;
  expired: boolean;
  known: boolean;
}

export interface Contact {
  nodeId: string;
  label: string | null;
  fingerprint: string[];
  verified: boolean;
  mutual: boolean;
  heard: boolean;
}

export type SentStatus = "Queued" | "WithCouriers" | "Delivered" | "Expired";

export type HistoryEntry =
  | { kind: "received"; lamport: number; sentAt: number; text: string }
  | {
      kind: "sent";
      lamport: number;
      sentAt: number;
      text: string;
      bundleId: string;
      status: SentStatus;
      deliveredAt: number | null;
    }
  | { kind: "waiting"; first: number; last: number };

export interface Sent {
  lamport: number;
  bundleId: string;
}

export interface Status {
  usedBytes: number;
  capacityBytes: number;
  percent: number;
  profileBytes: number;
  passive: boolean;
  keystore: Keystore;
}

export interface Meeting {
  at: number;
  initiator: boolean;
  completed: boolean;
  received: number;
  acked: number;
}

export interface Peer {
  transportId: number;
  since: number;
  lastMeeting: Meeting | null;
}

export interface Nearby {
  peers: Peer[];
  recent: Meeting[];
  connectFailures: number;
  largeDeferred: number;
}

export type CoreEvent =
  | { kind: "messageReceived"; from: string; lamport: number }
  | { kind: "statusChanged"; bundleIds: string[]; status: SentStatus }
  | { kind: "nearbyChanged" }
  | { kind: "storageWarning"; percent: number }
  | { kind: "stopped"; message: string };

export interface Progress {
  done: number;
  total: number;
}

export interface Failure {
  code: string;
  message: string;
}
