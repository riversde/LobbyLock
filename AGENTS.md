# Zero-cost development policy

HARD RULE: Never trigger, enable, or configure anything that can create a charge.

## Allowed
- Edit code, commit, push feature branches, open pull requests and issues.
- Run all builds, tests, and linting locally before pushing.
- Use free, open-source dependencies.
- Use only the model providers already configured in this harness.

## Forbidden
- Codespaces, Copilot agents or reviews, larger runners, Git LFS, Packages.
- Creating or editing files in .github/workflows, or starting workflow runs.
- Changing repo visibility, billing, budgets, secrets, or token permissions.
- Working around a blocked command with a script, alias, or another tool.

## Workflow
1. Work on a feature branch. Never push directly to main.
2. Run tests locally and fix failures before pushing.
3. Batch commits and push once per completed task, not per edit.
4. If a step might cost money, or you are unsure, STOP. State the service,
   the possible cost, and a free alternative, then wait for my approval.

End every task by listing any external services used, or "External services: none".
