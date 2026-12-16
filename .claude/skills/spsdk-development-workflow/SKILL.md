---
name: spsdk-development-workflow
description: >-
  Development workflow for the SPSDK project. Use this skill whenever working
  on an SPSDK Jira ticket, bug fix, feature, or any code change in the SPSDK
  repository. Provides step-by-step guidance for analysis, branching,
  implementation, testing, and code quality checks.
---

# SPSDK Development Workflow Skill

This skill documents the approved development process for SPSDK. Follow this workflow to ensure code quality, proper tracking, and consistency across the project.

## Server Access Information

### JIRA Server
- **URL**: https://jira.sw.nxp.com/
- **Project**: SPSDK
- **Ticket Format**: SPSDK-XXXX
- **Access Token**: Use environment variable `JIRA_PAT` or `JIRA_TOKEN_FOR_COPILOT` (legacy name); use whichever is set.

### Bitbucket Server
- **URL**: https://bitbucket.sw.nxp.com/
- **Repository**: PROVISIONING/spsdk
- **Access Token**: Use environment variable `SCM_PAT` or `BITBUCKET_TOKEN_FOR_COPILOT` (legacy name); use whichever is set.

### Jenkins Server
- **URL**: https://jenkins.nxp.com/diomedes/
- **Authentication**: HTTP Basic authentication with the Jenkins username and the API token from environment variable `GITHUB_COPILOT_JENKINS_TOKEN`. On Windows, use `$env:USERNAME` for the username.
- **Requests**: Send `Authorization: Basic <base64(username:token)>`; Bearer authentication does not work.
- **Security**: Read the token from the environment only. Never print it, include its value in commands or logs, or save it in files.

---

## Phase 1: Issue Analysis & Planning

### Checkpoint 1.1: Move Issue to Analysis — DO THIS FIRST
**As soon as you start working on a ticket, immediately move it to "Analysis" status in JIRA.**
This must be the very first action, before reading the issue or touching any code.

- [ ] **IMMEDIATELY** transition the JIRA ticket to **"Analysis"** status
- [ ] Read the full issue description, acceptance criteria, and any linked issues
- [ ] Review existing code/database related to the issue

### Checkpoint 1.2: Analyze if Code Change is Needed
- **Case A (No Code Changes Required)**:
  - [ ] Write detailed description of findings in JIRA comment
  - [ ] Move ticket to **"In Review"** status (see Checkpoint 1.3)
  - [ ] Request manual verification/closure from the assignee
  - [ ] DONE — no branch creation needed

- **Case B (Code Changes Required)**:
  - [ ] Document your analysis findings
  - [ ] Proceed to Phase 2: Branching & Implementation
  - [ ] Keep the ticket in **"Analysis"** until the PR is created (see Checkpoint 6.4)

### Checkpoint 1.3: JIRA Status Transitions
**There is no direct transition from "Analysis" to "In Review" — always go through "In Progress".**

- [ ] Open → **"Analysis"**: transition `Start Analysis`
- [ ] Analysis → **"In Progress"**: transition `Start Progress`
- [ ] In Progress → **"In Review"**: transition `Start Review`
- [ ] Look up the available transitions of the issue and select them by name, not by hardcoded ID
- [ ] Verify the resulting status after each transition
- [ ] Do **not** use `Resolve Issue` — resolving/closing is done by the assignee/reviewer after merge or verification

---

## Phase 2: Branching & Setup

### Checkpoint 2.1: Create Feature Branch

Branch naming convention:
```raw
[SPSDK-xxxx] Problem Name
```

With optional prefix:
```raw
bugfix/[SPSDK-xxxx]-problem-name
feature/[SPSDK-xxxx]-problem-name
```

**Important**: Branch off from **MASTER** unless user explicitly specifies otherwise (e.g., NPI branches, integration branches).

```bash
git checkout -B "bugfix/SPSDK-1234-fix-smr-verification"
```

**Important**: When pushing a new branch, always use `-u` flag to set upstream tracking:

```bash
git push -u origin feature/SPSDK-1234-feature-name
```

Without `-u`, VS Code will still show "Publish Branch" even though the branch exists on remote, because no upstream tracking is configured.

### Checkpoint 2.2: Verify Environment
- [ ] Using local venv if it exists in repo, otherwise create clean environment:
  uv pip install -e ".[all]"
  uv pip install -r requirements-develop.txt --extra-index-url https://nl2-nxrm.sw.nxp.com/repository/spsdk_pypi/simple
- [ ] If working with plugins, also install them:
  # From SPSDK plugins repository
  # https://bitbucket.sw.nxp.com/projects/SPSDK/repos/spsdk_plugins/browse
- [ ] Verify installation: `python -c "import spsdk; print(spsdk.__version__)"`

---

## Phase 3: Implementation

### Checkpoint 3.1: Investigation & Root Cause Analysis
**DO NOT make quick fixes without understanding the root cause.**

- [ ] Locate the relevant code/database files
- [ ] Trace the execution flow for the reported issue
- [ ] Identify the **root cause**, not just symptoms
- [ ] Document findings in git commits as you progress

### Checkpoint 3.2: Leverage Existing SPSDK APIs
**Prefer reusing existing patterns and APIs over creating new ones.**

- [ ] Check `spsdk/utils/` for common utilities
- [ ] Review similar implementations in the codebase
- [ ] Follow established patterns for device database lookups
- [ ] Ask user before introducing new patterns/APIs

### Checkpoint 3.3: Data & Configuration Changes
**Never modify data (YAML, database) without explicit user confirmation.**

- [ ] Identify which data files need changes
- [ ] **ALWAYS ask the user**: 
  - "I found that data file `spsdk/data/devices/mcxn556s/cmpa.json` needs updates. Can you confirm this is the correct source of truth?"
  - "Should I modify the database or request the change from the hardware/documentation team?"
- [ ] Wait for user approval before applying changes
- [ ] Document the reason for data changes in commit message

### Checkpoint 3.4: Implementation Best Practices
- [ ] Use existing SPSDK APIs and utilities
- [ ] Follow code conventions from AGENTS.md
- [ ] Add type annotations (full typing required)
- [ ] Add comprehensive docstrings (Google-style)
- [ ] Think through all implications of changes:
  - What else might break?
  - Are there edge cases?
  - Does this affect other families/devices?

---

## Phase 4: Testing

### Checkpoint 4.1: Unit Tests for New Code
**For every new feature or public API, add corresponding unit tests.**

- [ ] Create test file matching source structure: `tests/<module>/test_<feature>.py`
- [ ] Add `conftest.py` fixtures if needed
- [ ] Create test data in `tests/<module>/data/` directory
- [ ] Tests should cover:
  - Happy path (success case)
  - Error cases and edge cases
  - Integration with existing code

### Checkpoint 4.2: Verify Test Coverage
- [ ] Run tests locally: `pytest tests/<relevant_path>/`
- [ ] Check coverage is reasonable for new code
- [ ] All tests pass before moving to linting

### Checkpoint 4.3: Update the Changelog
For every user-visible change (new feature, behaviour change, bugfix), add an entry to `CHANGELOG.md` in the repository root (Keep a Changelog format, see the *Changelog* section in AGENTS.md):
- [ ] Add the entry under the topmost `## X.Y.Z - Unreleased` version, in the matching `### Added` / `### Changed` / `### Removed` / `### Fixed` / ... section
- [ ] Do **not** edit `docs/release_notes.md` — it only includes `CHANGELOG.md` into the documentation

---

## Phase 5: Code Quality Checks

### Checkpoint 5.1: Quick Lint Check (Fast Feedback Loop)
For first quick validation use RUFF only:
```bash
codecheck -c ruff -f
```
This auto-fixes most issues and provides immediate feedback.

### Checkpoint 5.2: Full Codecheck
Run complete code quality check:
```bash
codecheck -s -o reports
```

---

## Phase 6: Pull Request Creation

### Checkpoint 6.1: Push the Branch
Push the branch (if not already pushed) with the `-u` flag before creating the PR:
```bash
git push -u origin bugfix/SPSDK-1234-problem-name
```

### Checkpoint 6.2: Create the Pull Request
- **Target branch**: `master`, unless the user explicitly specified another integration/NPI branch.
- **Title**: matches the commit message subject, e.g. `[SPSDK-1234] Short description of what changed`.
- **Description**: structured with clear sections, e.g.:
  ```markdown
  ## Problem
  <what was broken/needed, from the user's perspective>

  ## Root Cause
  <what code path caused it, why>

  ## Fix
  <what was changed>

  ## Testing
  <tests added/updated, test commands run, codecheck results>

  ## Jira
  SPSDK-1234
  ```
- **Reviewers**: SPSDK PRs are always sent to the full core team as reviewers (mandatory, not optional). The team roster changes over time, so **do not hardcode names** — before creating the PR, derive the current standard reviewer list dynamically:
  1. `nxp_scm_pr_search` with `state: MERGED` (limit ~5) to get a few recent merged PRs.
  2. `nxp_scm_pr_get` on 2-3 of those PRs to read their `reviewers` field.
  3. The reviewer set is consistent across normal PRs (same core team on every PR) — use that same set for the new PR.
  4. If results are inconsistent or empty, ask the user for the correct reviewer list.
- Create the PR with `nxp_scm_pr_create`, passing the `reviewers` list derived above explicitly — **do not omit it**, the tool does not add default reviewers automatically.

### Checkpoint 6.3: Handle "Duplicate PR" Errors
Bitbucket only allows **one open PR per source/target branch pair**. If `nxp_scm_pr_create` fails with `DuplicatePullRequestException` (HTTP 409), a PR for that branch already exists (created by you or the user in the UI):
- [ ] Look up the existing PR ID from the error message (`existingPullRequest.id`) or via `nxp_scm_pr_search`.
- [ ] Do **not** try to create another one.
- [ ] If the existing PR's description/reviewers need fixing, use `nxp_scm_pr_update_description` (description) — reviewer changes currently require the Bitbucket UI or asking the user, as there is no dedicated "update reviewers" tool.

### Checkpoint 6.4: Link Back to JIRA
- [ ] Ensure the JIRA ticket has a comment summarizing root cause and fix (per Phase 1/3 documentation).
- [ ] The PR is auto-linked to JIRA via the `SPSDK-xxxx` branch name / title — verify with `nxp_jira_get_dev_status` if needed.
- [ ] **Move the ticket to "In Review" status** once the PR is open: `Start Progress` (→ In Progress), then `Start Review` (→ In Review). See Checkpoint 1.3.

---

## General Guidelines

### Communication & Decisions
- **Ask before implementing major changes** — Don't assume, verify with user
- **Prefer discussion over quick fixes** — Take time to understand the problem fully
- **Document your reasoning** — In commits, comments, and code
- **Escalate uncertainty** — Ask user if you're unsure about design/approach

### Common Pitfalls to Avoid
❌ **Don't**:
- Modify data files without user approval
- Make quick one-line fixes without understanding root cause
- Run linters directly (e.g., `black` instead of `codecheck`)
- Forget type annotations (mypy is strict)
- Create commits without JIRA ticket prefix
- Assume device database structure — verify first
- Skip tests for "simple" changes
- Add release notes anywhere other than `CHANGELOG.md`
- Leave temporary files/directories in the workspace (e.g., generated templates, test outputs)

✅ **Do**:
- **Move ticket to "Analysis" immediately when starting work**
- **Move ticket to "In Review" after the PR is created**
- Ask questions when unsure
- Use existing APIs and patterns
- Run full `codecheck` before PR
- Write comprehensive tests
- Format commits with ticket reference
- Document complex logic
- Consider side effects and implications
- **Clean up after yourself** — delete any temporary files, generated templates, test outputs, or scratch directories created during investigation. Use `Remove-Item -Recurse -Force` for directories
