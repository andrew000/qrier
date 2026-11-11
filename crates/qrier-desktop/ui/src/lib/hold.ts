// Утримання кнопки 2 с — захист від випадкового натискання, а не межа безпеки (docs/plan-ui.md).
// Чистий стан із впорскуваним годинником: перевіряє vitest.

export const HOLD_MS = 2000;

export class Hold {
  private startedAt: number | null = null;
  private fired = false;
  private readonly onDone: () => void;
  private readonly ms: number;
  private readonly now: () => number;

  constructor(onDone: () => void, ms: number = HOLD_MS, now: () => number = () => performance.now()) {
    this.onDone = onDone;
    this.ms = ms;
    this.now = now;
  }

  start(): void {
    if (this.startedAt === null && !this.fired) {
      this.startedAt = this.now();
    }
  }

  /** Відпускання раніше скидає відлік. */
  cancel(): void {
    if (!this.fired) {
      this.startedAt = null;
    }
  }

  /** Частка від 0 до 1. */
  progress(): number {
    if (this.fired) return 1;
    if (this.startedAt === null) return 0;
    return Math.min(1, (this.now() - this.startedAt) / this.ms);
  }

  /** Перевіряє час; викликає `onDone` рівно один раз. */
  tick(): boolean {
    if (!this.fired && this.progress() >= 1) {
      this.fired = true;
      this.onDone();
    }
    return this.fired;
  }
}
