import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { ActionBadge, Badge, RiskGauge, SeverityBadge } from "./ui";

describe("UI primitives", () => {
  it("renders badges with semantic text", () => {
    render(
      <div>
        <Badge tone="accent">active</Badge>
        <SeverityBadge severity="high" />
        <ActionBadge action="require_approval" />
      </div>,
    );
    expect(screen.getByText("active")).toBeInTheDocument();
    expect(screen.getByText("high")).toBeInTheDocument();
    expect(screen.getByText("require approval")).toBeInTheDocument();
  });

  it("renders risk gauge with clamped score label", () => {
    render(<RiskGauge score={0.92} />);
    expect(screen.getByText(/92 \/ 100/)).toBeInTheDocument();
    expect(screen.getByText(/critical/)).toBeInTheDocument();
  });
});
