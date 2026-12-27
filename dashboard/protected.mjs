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
const page = await browser.newPage({ viewport: { width: 1440, height: 1050 } });
const errors = [];
page.on("pageerror", (err) => errors.push(err.message));
page.on("dialog", (dialog) => dialog.accept());
page.setDefaultTimeout(8000);
const click = (name) =>
  page.getByRole("button", { name, exact: true }).first().click();
const shot = (name) =>
  page.screenshot({
    path: process.argv[3] + "/" + name + ".png",
    fullPage: true,
  });
try {
  await page.goto(process.argv[2]);
  await page.locator("input[type=password]").fill("disposable-rehearsal");
  await click("Sign in");
  await click("Protected services");
  await click("Add protection");
  await page.getByLabel("Service name").fill("Browser fixture");
  await page.getByLabel("Destination port").fill("587");
  await page.getByLabel("Requirement").selectOption("drop");
  await click("Save protection");
  await page.getByText("Browser fixture", { exact: true }).waitFor();
  await shot("protections");
  await page
    .getByRole("article")
    .filter({ hasText: "Browser fixture" })
    .getByText("Edit")
    .click();
  await click("Delete protection");
  await expect(page.getByText("Browser fixture", { exact: true })).toHaveCount(
    0,
  );
  await click("Intelligence");
  await page.locator("summary").filter({ hasText: "packets" }).first().click();
  await click("Investigate");
  await page.getByText(/11 allowed/).waitFor();
  await shot("investigation");
  await click("Create rule");
  await expect(page.getByLabel("Duration")).toHaveValue("60");
  const port = page.getByLabel("Port (blank for all)");
  await port.fill("");
  await port.blur();
  await click("Save and preview");
  await page
    .getByText(/Passing → Conflict/)
    .first()
    .waitFor();
  await shot("broad");
  await port.fill("22");
  await port.blur();
  await click("Save and preview");
  await page.getByText("Recorded traffic impact").waitFor();
  await expect(page.getByText(/Passing → Conflict/)).toHaveCount(0);
  await page.setViewportSize({ width: 390, height: 844 });
  await shot("mobile");
  await page.setViewportSize({ width: 1440, height: 1050 });
  await click("Approve and activate");
  await click("Roll back");
  await click("Responses");
  await page.getByText("rollback", { exact: true }).first().waitFor();
  await shot("history");
  await page.getByText("Review evidence and deployment").first().click();
  await click("Load reviewed draft");
  await page.getByText("Policy draft", { exact: true }).waitFor();
  expect(errors).toEqual([]);
  console.log(
    "PASS browser protection CRUD, investigation, broad and narrow reviews, rollback and history",
  );
} catch (e) {
  await shot("failure");
  console.error(
    errors,
    await page
      .locator("body")
      .innerText()
      .then((s) => s.slice(0, 700)),
  );
  throw e;
} finally {
  await browser.close();
}
