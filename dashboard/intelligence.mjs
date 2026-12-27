import { chromium, expect } from "@playwright/test";
import fs from "node:fs";

const root = process.env.LOCALAPPDATA + "/ms-playwright";
const executablePath =
  process.platform === "win32"
    ? root +
      "/" +
      fs.readdirSync(root).find((name) => name.startsWith("chromium-")) +
      "/chrome-win64/chrome.exe"
    : undefined;
const browser = await chromium.launch({ executablePath });
try {
  const page = await browser.newPage();
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  page.setDefaultTimeout(8000);
  await page.goto(process.argv[2]);
  const click = (name) =>
    page.getByRole("button", { name, exact: true }).click();
  await page.locator("input[type=password]").fill("disposable-rehearsal");
  await click("Sign in");
  await click("Intelligence");
  await page.locator("summary").filter({ hasText: "2 alerts" }).click();
  await page
    .locator("summary")
    .filter({ hasText: "4 packets" })
    .first()
    .click();
  await click("Investigate");
  await page.getByRole("button", { name: "Create rule" }).waitFor();
  await page
    .locator("summary")
    .filter({ hasText: /^host · alert at 6 packets/ })
    .click();
  const host = page
    .locator("details")
    .filter({
      has: page.locator("summary").filter({ hasText: /^host · alert at/ }),
    })
    .first();
  await host.getByLabel("Sensitivity (standard deviations)").selectOption("4");
  await expect(host.locator("summary")).toContainText("alert at 5 packets");
  await page.getByLabel("Start (Unix seconds)").fill(process.argv[3]);
  await page.getByLabel("End (inclusive)").fill(process.argv[4]);
  await host.getByRole("button", { name: "Review baseline refresh" }).click();
  await page.getByText("Baseline review for host").waitFor();
  await page.getByLabel("Administrator password").fill("disposable-rehearsal");
  await click("Approve trusted baseline");
  await expect(host.locator("summary")).toContainText("alert at 12 packets");
  await expect(page.getByText("Baseline review for host")).toHaveCount(0);
  expect(errors).toEqual([]);
  console.log(
    "PASS browser alert grouping, investigation, sensitivity and approved refresh",
  );
} finally {
  await browser.close();
}
