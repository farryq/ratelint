import { describe, expect, it } from "vitest";
import { getStagedFiles } from "../src/baseline.js";

describe("ratelint v0.4.0 --staged git pre-commit helper", () => {
  it("returns an array of staged file paths without throwing outside or inside a git repo", () => {
    const files = getStagedFiles(process.cwd());
    expect(Array.isArray(files)).toBe(true);
  });
});
