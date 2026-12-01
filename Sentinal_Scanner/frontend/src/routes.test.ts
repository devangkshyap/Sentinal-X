import assert from "node:assert/strict";
import test from "node:test";
import { appRoutes, pageForLocation, pathForPage } from "./routes.ts";

test("all application page routes are unique and reversible", () => {
  const paths = appRoutes.map(route => route.path);
  const names = appRoutes.map(route => route.name);

  assert.equal(new Set(paths).size, paths.length);
  assert.equal(new Set(names).size, names.length);
  for (const route of appRoutes) {
    assert.equal(pathForPage(route.name), route.path);
    assert.equal(pageForLocation(route.path, "", ""), route.name);
  }
});

test("root URL resolves to the dashboard", () => {
  assert.equal(pageForLocation("/", "", ""), "Dashboard");
});

test("legacy query routes continue to resolve known pages", () => {
  assert.equal(pageForLocation("/", "", "?page=Scans"), "Scans");
  assert.equal(pageForLocation("/", "", "?page=Assets"), "Attack Surface");
  assert.equal(pageForLocation("/", "", "?page=Unknown"), null);
});

test("legacy privacy and terms hash routes continue to resolve", () => {
  assert.equal(pageForLocation("/", "#/privacy", ""), "Privacy Policy");
  assert.equal(pageForLocation("/", "#/terms", ""), "Terms and Conditions");
});

test("unknown paths are not mistaken for application pages", () => {
  assert.equal(pageForLocation("/not-a-page", "", ""), null);
  assert.equal(pageForLocation("/scans/", "", ""), "Scans");
  assert.equal(pathForPage("Not a page"), undefined);
});
