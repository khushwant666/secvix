import { describe, expect, it, vi } from "vitest";

// Deterministic DNS: evil.example.com rebinds to loopback,
// metadata.example.com resolves to the cloud metadata address,
// everything else is public.
vi.mock("node:dns/promises", () => ({
  lookup: async (hostname: string) => {
    if (hostname === "evil.example.com") {
      return [{ address: "127.0.0.1", family: 4 }];
    }
    if (hostname === "metadata.example.com") {
      return [{ address: "169.254.169.254", family: 4 }];
    }
    return [{ address: "93.184.216.34", family: 4 }];
  },
}));

import { assertUrlAllowed } from "../src/http/safeFetch.js";

describe("assertUrlAllowed SSRF guard", () => {
  it("blocks private/loopback literal hosts by default", async () => {
    await expect(assertUrlAllowed("http://127.0.0.1:8080/agent")).rejects.toThrow(
      /private or link-local/,
    );
    await expect(assertUrlAllowed("http://10.0.0.5/agent")).rejects.toThrow(
      /private or link-local/,
    );
    await expect(assertUrlAllowed("http://192.168.1.10/agent")).rejects.toThrow(
      /private or link-local/,
    );
    await expect(assertUrlAllowed("http://[::1]:8080/agent")).rejects.toThrow(
      /private or link-local/,
    );
    await expect(
      assertUrlAllowed("http://[::ffff:127.0.0.1]/agent"),
    ).rejects.toThrow(/private or link-local/);
    await expect(assertUrlAllowed("http://localhost:8080/agent")).rejects.toThrow(
      /not allowed/,
    );
  });

  it("allows literal private/loopback hosts with explicit opt-in", async () => {
    await expect(
      assertUrlAllowed("http://127.0.0.1:8080/agent", {
        allowPrivateTargets: true,
      }),
    ).resolves.toBeInstanceOf(URL);
    await expect(
      assertUrlAllowed("http://localhost:8080/agent", {
        allowPrivateTargets: true,
      }),
    ).resolves.toBeInstanceOf(URL);
    await expect(
      assertUrlAllowed("http://192.168.1.10/agent", {
        allowPrivateTargets: true,
      }),
    ).resolves.toBeInstanceOf(URL);
  });

  it("still blocks metadata endpoints with allowPrivateTargets", async () => {
    await expect(
      assertUrlAllowed("http://169.254.169.254/latest/meta-data/", {
        allowPrivateTargets: true,
      }),
    ).rejects.toThrow(/metadata/);
    await expect(
      assertUrlAllowed("http://metadata.google.internal/computeMetadata/v1/", {
        allowPrivateTargets: true,
      }),
    ).rejects.toThrow(/metadata/);
  });

  it("allows metadata endpoint only when explicitly listed", async () => {
    await expect(
      assertUrlAllowed("http://169.254.169.254/latest/meta-data/", {
        allowedPrivateHosts: ["169.254.169.254"],
      }),
    ).resolves.toBeInstanceOf(URL);
  });

  it("blocks DNS rebinding even with allowPrivateTargets", async () => {
    await expect(
      assertUrlAllowed("http://evil.example.com/agent", {
        allowPrivateTargets: true,
      }),
    ).rejects.toThrow(/DNS-rebinding/);
    await expect(
      assertUrlAllowed("http://metadata.example.com/agent", {
        allowPrivateTargets: true,
      }),
    ).rejects.toThrow(/metadata/);
  });

  it("allows a named private host only when explicitly listed", async () => {
    await expect(
      assertUrlAllowed("http://evil.example.com/agent", {
        allowedPrivateHosts: ["evil.example.com"],
      }),
    ).resolves.toBeInstanceOf(URL);
    await expect(
      assertUrlAllowed("http://agent.local:8080/agent", {
        allowPrivateTargets: true,
      }),
    ).rejects.toThrow(/internal hostname/);
    await expect(
      assertUrlAllowed("http://agent.local:8080/agent", {
        allowedPrivateHosts: ["agent.local"],
      }),
    ).resolves.toBeInstanceOf(URL);
  });

  it("allows public targets by default", async () => {
    await expect(
      assertUrlAllowed("https://api.example.com/agent"),
    ).resolves.toBeInstanceOf(URL);
    await expect(assertUrlAllowed("http://8.8.8.8/agent")).resolves.toBeInstanceOf(
      URL,
    );
  });

  it("rejects non-http schemes", async () => {
    await expect(assertUrlAllowed("file:///etc/passwd")).rejects.toThrow(
      /Only http and https/,
    );
  });
});
