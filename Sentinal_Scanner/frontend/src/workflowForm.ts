export const DEFAULT_WORKFLOW_NAME = "Authenticated API check";
export const DEFAULT_WORKFLOW_STEP_NAME = "Login";

type RequiredWorkflowStep = {
  name: string;
  url: string;
};

export function getWorkflowRequiredFieldError(
  name: string,
  steps: readonly RequiredWorkflowStep[],
): string | null {
  if (!name.trim()) return "Enter a workflow name before saving.";

  const missingStep = steps.findIndex(step => !step.name.trim() || !step.url.trim());
  if (missingStep === -1) return null;

  const step = steps[missingStep];
  return !step.name.trim()
    ? `Enter a name for step ${missingStep + 1}.`
    : `Enter a relative URL path for step ${missingStep + 1}.`;
}

export function normalizeWorkflowRequiredFields<T extends RequiredWorkflowStep>(
  name: string,
  steps: readonly T[],
): { name: string; steps: T[] } {
  return {
    name: name.trim(),
    steps: steps.map(step => ({
      ...step,
      name: step.name.trim(),
      url: step.url.trim(),
    })),
  };
}
