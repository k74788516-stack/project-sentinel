import { expect, test } from "@playwright/test";

test.describe("Project Sentinel — Production Build & Responsive Browser Security Suite", () => {
  test("verifies AuthGate security, Demo Viewer RBAC isolation, responsive pages, and zero runtime/CSP errors", async ({
    page,
    request,
  }, testInfo) => {
    const pageErrors: string[] = [];
    const consoleErrors: string[] = [];
    const serverErrors: string[] = [];

    page.on("pageerror", (err) => pageErrors.push(err.message));
    page.on("console", (msg) => {
      if (msg.type() === "error") consoleErrors.push(msg.text());
    });
    page.on("response", (res) => {
      if (res.status() >= 400 && !res.url().includes("favicon")) {
        serverErrors.push(`${res.status()} ${res.url()}`);
      }
    });

    // 1. Check security headers & unauthenticated rejections directly against live production server
    const healthRes = await request.get("/api/health");
    expect(healthRes.status()).toBe(200);
    const hdrs = healthRes.headers();
    expect(hdrs["x-content-type-options"]).toBe("nosniff");
    expect(hdrs["x-frame-options"]).toBe("DENY");
    expect(hdrs["content-security-policy"]).toContain("default-src 'self'");
    expect(hdrs["x-powered-by"]).toBeUndefined();

    const ssoRes = await request.post("/api/auth/session", {
      data: { mode: "operator_sso" },
    });
    expect(ssoRes.status()).toBe(403);

    const dashUnauth = await request.get("/api/dashboard");
    expect(dashUnauth.status()).toBe(401);

    const cronUnauth = await request.get("/api/cron/monitor");
    expect(cronUnauth.status()).toBe(401);

    // 2. Load AuthGate & ensure NO 1-click Admin/Operator button is exposed
    await page.goto("/", { waitUntil: "networkidle" });
    await expect(page.getByText(/Sign in as Operator/i)).toHaveCount(0);
    const demoBtn = page.getByRole("button", {
      name: /Explore Read-Only Demo Sandbox/i,
    });
    await expect(demoBtn).toBeVisible();

    // Verify no horizontal overflow on AuthGate across viewports
    const authOverflow = await page.evaluate(
      () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
    );
    expect(authOverflow).toBeLessThanOrEqual(2);

    // 3. Enter isolated Read-Only Demo Viewer session cleanly
    await demoBtn.click();
    await expect(page.getByRole("heading", { name: /Project Sentinel/i })).toBeVisible({
      timeout: 20_000,
    });
    await expect(page.getByText(/VIEWER · Verified/i)).toBeVisible();

    // Verify browser cookie session enforces 403 FORBIDDEN on operational mutations
    const probeAll = await page.request.post("/api/services/probe-all");
    const fault = await page.request.post("/api/telemetry/fault-inject", {
      data: { scenarioId: "high_cpu" },
    });
    const esc = await page.request.post("/api/incidents/auto-escalate");
    expect([probeAll.status(), fault.status(), esc.status()]).toEqual([403, 403, 403]);

    // Helper for desktop/tablet/mobile navigation
    const navigateTo = async (title: string) => {
      if (testInfo.project.name !== "desktop") {
        const openMenu = page.getByRole("button", { name: "Open navigation" });
        if (await openMenu.isVisible()) {
          await openMenu.click();
        }
      }
      await page.locator(`aside.sidebar button[title="${title}"]`).click();
      await page.waitForTimeout(300);
      const overflow = await page.evaluate(
        () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
      );
      expect(overflow).toBeLessThanOrEqual(2);
    };

    // 4. Exercise key views cleanly across viewports without background 403/500 errors
    await navigateTo("Services");
    await expect(page.getByText(/Monitored Services/i)).toBeVisible();

    await navigateTo("Incidents");
    await expect(page.getByRole("heading", { name: "Incidents" })).toBeVisible();

    await navigateTo("AI Investigation");
    await expect(page.getByRole("heading", { name: "AI Investigation" })).toBeVisible();

    await navigateTo("Recovery Center");
    await expect(page.getByRole("heading", { name: "Recovery Center" })).toBeVisible();

    await navigateTo("Topology Map");
    await expect(page.locator(".react-flow")).toBeVisible({ timeout: 10_000 });
    expect(await page.locator(".react-flow__node").count()).toBeGreaterThan(0);

    await navigateTo("AI Evaluation");
    await expect(page.getByRole("heading", { name: "AI Evaluation" })).toBeVisible();

    await navigateTo("Settings");
    await expect(page.getByRole("heading", { name: "Settings" })).toBeVisible();

    expect(pageErrors).toEqual([]);
    expect(consoleErrors).toEqual([]);
    expect(serverErrors).toEqual([]);
  });
});
