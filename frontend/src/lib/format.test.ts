import { describe, expect, it } from "vitest";
import { actionLabel, actionTone, formatMs, formatNumber, riskColor, riskLabel, severityTone } from "./format";

describe("format helpers", () => {
  it("maps severities and actions to semantic tones", () => {
    expect(severityTone("critical")).toBe("critical");
    expect(severityTone("high")).toBe("danger");
    expect(severityTone("none")).toBe("neutral");
    expect(actionTone("block")).toBe("danger");
    expect(actionTone("redact")).toBe("info");
    expect(actionTone("allow")).toBe("success");
    expect(actionLabel("require_approval")).toBe("require approval");
  });

  it("formats numbers and latency", () => {
    expect(formatNumber(12345)).toBe("12,345");
    expect(formatMs(0.4)).toBe("<1 ms");
    expect(formatMs(42.6)).toBe("43 ms");
    expect(formatMs(1500)).toBe("1.50 s");
  });

  it("maps risk scores to labels and colors", () => {
    expect(riskLabel(0)).toBe("none");
    expect(riskLabel(0.2)).toBe("low");
    expect(riskLabel(0.5)).toBe("medium");
    expect(riskLabel(0.7)).toBe("high");
    expect(riskLabel(0.95)).toBe("critical");
    expect(riskColor(0.95)).toContain("critical");
  });
});
