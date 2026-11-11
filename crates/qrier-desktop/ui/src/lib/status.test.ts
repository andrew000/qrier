import { describe, expect, it } from "vitest";
import {
  contactName,
  fingerprintLines,
  formatBytes,
  laterStatus,
  STATUS_HINT,
  STATUS_TEXT,
  utf8Length,
} from "./status";

describe("статуси", () => {
  it("мають текст і підказку для кожного стану", () => {
    for (const status of ["Queued", "WithCouriers", "Delivered", "Expired"] as const) {
      expect(STATUS_TEXT[status].length).toBeGreaterThan(0);
      expect(STATUS_HINT[status].length).toBeGreaterThan(0);
    }
    expect(STATUS_TEXT.WithCouriers).toBe("у кур’єрів");
  });

  it("подія не повертає статус назад", () => {
    expect(laterStatus("Queued", "WithCouriers")).toBe("WithCouriers");
    expect(laterStatus("Delivered", "WithCouriers")).toBe("Delivered");
    expect(laterStatus("WithCouriers", "Expired")).toBe("Expired");
    expect(laterStatus("Expired", "Delivered")).toBe("Delivered");
    expect(laterStatus("Delivered", "Expired")).toBe("Delivered");
  });
});

describe("форматування", () => {
  it("рахує байти UTF-8", () => {
    expect(utf8Length("abc")).toBe(3);
    expect(utf8Length("ї")).toBe(2);
    expect(utf8Length("😀")).toBe(4);
  });

  it("показує розміри", () => {
    expect(formatBytes(512)).toBe("512 Б");
    expect(formatBytes(1536)).toBe("1.5 КіБ");
    expect(formatBytes(2 * 1024 ** 3)).toBe("2 ГіБ");
  });

  it("ділить відбиток на два рядки по три слова", () => {
    expect(fingerprintLines(["a", "b", "c", "d", "e", "f"])).toEqual(["a b c", "d e f"]);
  });

  it("називає контакт міткою або двома словами відбитка", () => {
    const contact = {
      nodeId: "00",
      label: null,
      fingerprint: ["abandon", "ability", "able", "about", "above", "absent"],
      verified: false,
      mutual: false,
      heard: false,
    };
    expect(contactName(contact)).toBe("abandon ability");
    expect(contactName({ ...contact, label: "Оля" })).toBe("Оля");
  });
});
