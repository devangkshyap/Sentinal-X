import assert from "node:assert/strict";
import test from "node:test";
import {
  DEFAULT_WORKFLOW_NAME,
  DEFAULT_WORKFLOW_STEP_NAME,
  getWorkflowRequiredFieldError,
  normalizeWorkflowRequiredFields,
} from "./workflowForm.ts";

test("Create Workflow submits its displayed default name and step name", () => {
  const form = {
    name: DEFAULT_WORKFLOW_NAME,
    steps: [{ name: DEFAULT_WORKFLOW_STEP_NAME, method: "GET", url: "/" }],
  };

  assert.equal(getWorkflowRequiredFieldError(form.name, form.steps), null);
  assert.deepEqual(normalizeWorkflowRequiredFields(form.name, form.steps), {
    name: "Authenticated API check",
    steps: [{ name: "Login", method: "GET", url: "/" }],
  });
});

test("required validation treats whitespace-only values as empty", () => {
  assert.equal(getWorkflowRequiredFieldError("  ", [{ name: "Login", url: "/" }]),
    "Enter a workflow name before saving.");
  assert.equal(getWorkflowRequiredFieldError("Example", [{ name: " \t", url: "/" }]),
    "Enter a name for step 1.");
  assert.equal(getWorkflowRequiredFieldError("Example", [{ name: "Login", url: "  " }]),
    "Enter a relative URL path for step 1.");
});

test("valid workflow fields are trimmed before the save payload is built", () => {
  assert.deepEqual(
    normalizeWorkflowRequiredFields("  Example  ", [{ name: " Login ", url: " /login " }]),
    { name: "Example", steps: [{ name: "Login", url: "/login" }] },
  );
});
