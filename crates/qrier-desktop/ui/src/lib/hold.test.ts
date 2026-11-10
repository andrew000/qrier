import { describe, expect, it } from "vitest";
import { Hold, HOLD_MS } from "./hold";

describe("утримання", () => {
  it("спрацьовує рівно один раз після 2 с", () => {
    let time = 0;
    let fired = 0;
    const hold = new Hold(() => (fired += 1), HOLD_MS, () => time);
    hold.start();
    time = 1999;
    expect(hold.tick()).toBe(false);
    expect(hold.progress()).toBeCloseTo(0.9995);
    time = 2000;
    expect(hold.tick()).toBe(true);
    time = 5000;
    hold.tick();
    expect(fired).toBe(1);
  });

  it("відпускання скидає відлік", () => {
    let time = 0;
    let fired = 0;
    const hold = new Hold(() => (fired += 1), HOLD_MS, () => time);
    hold.start();
    time = 1500;
    hold.cancel();
    expect(hold.progress()).toBe(0);
    hold.start();
    time = 3000;
    expect(hold.tick()).toBe(false);
    expect(hold.progress()).toBe(0.75);
    time = 3500;
    expect(hold.tick()).toBe(true);
    expect(fired).toBe(1);
  });

  it("без натискання нічого не відбувається", () => {
    let time = 0;
    const hold = new Hold(
      () => {
        throw new Error("не мало спрацювати");
      },
      HOLD_MS,
      () => time,
    );
    time = 10_000;
    expect(hold.tick()).toBe(false);
  });
});
