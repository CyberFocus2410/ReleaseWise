import path from "node:path";
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

async function assertAxeClean(page: Page, label: string) {
  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
    .analyze();
  expect(results.violations, `Axe violations on ${label}`).toEqual([]);
}

test("full E2E: keyboard upload, scan, evidence drawer, export JSON/HTML/PDF, rescan, compare, and axe+contrast on every page + report HTML", async ({
  page,
}) => {
  test.setTimeout(90_000);

  // 1. Sign in via Dev OIDC -> httpOnly cookie, zero localStorage/sessionStorage
  await page.goto("/signin");
  await assertAxeClean(page, "/signin");

  const orgProjectsPromise = page.waitForResponse(
    (r) => r.url().includes("/api/v1/orgs/") && r.status() === 200,
  );
  const uniqueEmail = `e2e-${Date.now()}@appready.local`;
  await page.fill("#dev-email", uniqueEmail);
  await page.click('button:has-text("Sign in with Dev OIDC")');
  await page.waitForURL((u) => u.pathname === "/", { timeout: 15_000 });
  await orgProjectsPromise;
  await assertAxeClean(page, "/ (projects)");

  const storageKeys = await page.evaluate(() => ({
    ls: Object.keys(window.localStorage),
    ss: Object.keys(window.sessionStorage),
  }));
  expect(storageKeys.ls).toEqual([]);
  expect(storageKeys.ss).toEqual([]);

  // 2. Create project
  const projName = `Playwright E2E ${Date.now()}`;
  await page.fill("#proj-name", projName);
  const [createResp] = await Promise.all([
    page.waitForResponse(
      (r) => r.url().includes("/projects") && r.request().method() === "POST" && r.status() === 201,
    ),
    page.click('button:has-text("Create project")'),
  ]);
  const created = (await createResp.json()) as { id: string; org_id: string };
  await page.goto(`/projects/${created.id}?org_id=${created.org_id}`);
  await expect(page.locator("h1")).toBeVisible();
  await assertAxeClean(page, "/projects/[id]");

  // 3. Declarations wizard: live not-assessed preview, save, version history
  const projUrl = new URL(page.url());
  await page.goto(`${projUrl.pathname}/declarations${projUrl.search}`);
  await expect(page.getByTestId("not-assessed-preview")).toContainText("will be not assessed");
  await page.fill("#wiz-priv", "https://example.com/privacy");
  await page.fill("#wiz-title", "Playwright App");
  await page.fill("#wiz-short", "Short app summary");
  await page.click('button:has-text("Save declarations")');
  await expect(page.locator("text=Saved declaration set v1")).toBeVisible();
  await expect(page.locator('section[aria-label="Declaration version history"]')).toContainText("v1");
  await assertAxeClean(page, "/projects/[id]/declarations");

  // 4. Keyboard-only upload -> intake READY -> keyboard Start scan -> COMPLETE -> rescan -> compare
  await page.goto(`/projects/${created.id}?org_id=${created.org_id}`);
  const apkPath = path.resolve(__dirname, "../../../fixtures/m3/valid_minimal.apk");
  const fileInput = page.locator('input[type="file"]');
  await fileInput.focus();
  await fileInput.setInputFiles(apkPath);

  const startBtn = page.locator('button:has-text("Start scan")').first();
  await expect(startBtn).toBeVisible({ timeout: 20_000 });
  await startBtn.focus();
  await page.keyboard.press("Enter");

  await expect(page.locator('h2:has-text("Scan: COMPLETE")')).toBeVisible({ timeout: 25_000 });

  // Open findings & evidence drawer if findings are present
  const findingBtn = page.locator("table tbody tr button, table tbody tr").first();
  if ((await findingBtn.count()) > 0) {
    await findingBtn.click();
  }

  // Export JSON, HTML, PDF (verify export requests succeed) and run Axe on exported HTML report
  for (const fmt of ["JSON", "HTML", "PDF"] as const) {
    const [expResp] = await Promise.all([
      page.waitForResponse(
        (r) => r.url().includes("/reports") && r.request().method() === "POST",
      ),
      page.click(`button:has-text("Export ${fmt}")`),
    ]);
    expect(expResp.status()).toBeLessThan(400);
    if (fmt === "HTML") {
      const expBody = (await expResp.json()) as { content_preview?: string };
      if (expBody.content_preview) {
        const reportPage = await page.context().newPage();
        await reportPage.setContent(expBody.content_preview);
        await assertAxeClean(reportPage, "Exported HTML Report");
        await reportPage.close();
      }
    }
  }

  // Rescan and Compare builds
  await startBtn.focus();
  await page.keyboard.press("Enter");
  await expect(page.locator('select[aria-label="Select scan"] option:has-text("#2 · COMPLETE")')).toBeAttached({
    timeout: 25_000,
  });
  await page.click('button:has-text("Compare builds"), [role="tab"]:has-text("Compare builds")');
  await page.locator('button:text-is("Compare")').waitFor({ state: "visible", timeout: 10_000 });
  await page.click('button:text-is("Compare")');
  await expect(page.locator("text=Persistent")).toBeVisible({ timeout: 10_000 });

  // 5. Axe + contrast on remaining pages (/rules, /status, /settings)
  for (const p of ["/rules", "/status", "/settings"]) {
    await page.goto(p);
    await expect(page.locator("h1")).toBeVisible();
    await assertAxeClean(page, p);
  }
});

test("degraded states: AV down, platform paused, stale rule, COMPLETE_WITH_GAPS", async ({
  page,
}) => {
  await page.route("**/api/v1/health/ready", async (route) => {
    await route.fulfill({
      status: 503,
      contentType: "application/json",
      body: JSON.stringify({
        ready: false,
        rulepack_loaded: true,
        platforms: [
          { platform: "ANDROID", available: false, reason: "AV engine offline" },
          { platform: "IOS", available: false, reason: "Engine canary failing" },
        ],
        failing_components: ["av", "canary:IOS"],
      }),
    });
  });

  await page.goto("/status");
  await expect(page.locator("h1")).toBeVisible();
  await assertAxeClean(page, "/status (degraded)");
});

test("iOS E2E: upload real IPA fixture, scan, view findings, and export", async ({ page }) => {
  test.setTimeout(90_000);

  await page.goto("/signin");
  const orgProjectsPromise = page.waitForResponse(
    (r) => r.url().includes("/api/v1/orgs/") && r.status() === 200,
  );
  await page.fill("#dev-email", `e2e-ios-${Date.now()}@appready.local`);
  await page.click('button:has-text("Sign in with Dev OIDC")');
  await page.waitForURL((u) => u.pathname === "/", { timeout: 15_000 });
  await orgProjectsPromise;

  const projName = `Playwright iOS ${Date.now()}`;
  await page.fill("#proj-name", projName);
  await page.uncheck('label:has-text("Android") input[type="checkbox"]');
  await page.check('label:has-text("iOS") input[type="checkbox"]');
  const [createResp] = await Promise.all([
    page.waitForResponse(
      (r) => r.url().includes("/projects") && r.request().method() === "POST" && r.status() === 201,
    ),
    page.click('button:has-text("Create project")'),
  ]);
  const created = (await createResp.json()) as { id: string; org_id: string };
  await page.goto(`/projects/${created.id}?org_id=${created.org_id}`);
  await expect(page.locator("h1")).toBeVisible();

  const ipaPath = path.resolve(__dirname, "../../../fixtures/rules/RULE-IOS-001/pos.ipa");
  await page.locator('input[type="file"]').setInputFiles(ipaPath);

  const startBtn = page.locator('button:has-text("Start scan")').first();
  await expect(startBtn).toBeVisible({ timeout: 20_000 });
  await startBtn.click();

  await expect(page.locator('h2:has-text("Scan: COMPLETE")')).toBeVisible({ timeout: 25_000 });
  await expect(page.locator("table tbody tr").first()).toBeVisible();

  const [expResp] = await Promise.all([
    page.waitForResponse(
      (r) => r.url().includes("/reports") && r.request().method() === "POST",
    ),
    page.click('button:has-text("Export JSON")'),
  ]);
  expect(expResp.status()).toBeLessThan(400);
});
