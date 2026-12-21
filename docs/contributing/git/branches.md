# Branch Rules

These rules apply to working branches.
Long-lived branches such as `main`, `develop`, and release branches keep their own names.

## Branch Types

The branch type represents the primary purpose of the overall task.
Branch types are the [commit types](commits.md#commit-types) except `test`.

| Type | Purpose | Example name |
|---|---|---|
| `feat` | Add a new feature | `feat/12-add-member-search` |
| `fix` | Fix a bug | `fix/18-handle-expired-token` |
| `refactor` | Improve code structure without changing behavior | `refactor/23-simplify-auth-validation` |
| `docs` | Add or update documentation | `docs/1-define-git-conventions` |
| `chore` | Maintenance that fits no more specific type | `chore/24-update-editor-settings` |
| `perf` | Improve performance | `perf/31-reduce-search-queries` |
| `ci` | Change CI configuration, workflows, or scripts | `ci/add-lint-check` |
| `build` | Change the build system or external dependencies | `build/27-update-dependencies` |
| `style` | Apply formatting that does not change behavior | `style/apply-code-formatting` |
| `revert` | Revert a previous change | `revert/35-member-search` |

Do not use a separate `test` branch type.
Include feature tests in `feat` tasks, regression tests in `fix` tasks, and tests accompanying a refactor in `refactor` tasks.
Use `chore` for standalone test improvements,
and `ci` or `build` for test environment changes when one of them fits.

## Branch Names and Issue References

Write the description in lowercase English words separated by hyphens;
keep an issue key in the casing its tracker uses.
When a related issue exists, put its reference after the type:
the number for a GitHub issue in this repository,
or the key for an issue in another tracker (Jira, Linear, and so on), written the way that tracker recognizes it.
For a GitHub issue in another repository, omit the reference from the branch name; the commit carries it.
Omit the reference when no issue exists.
Do not open an issue for a small task just to satisfy the naming format.
A branch created before its issue may keep its name.

```text
Task with a GitHub issue
<type>/<issue-number>-<description>
docs/1-define-git-conventions

Task with an issue in another tracker
<type>/<issue-key>-<description>
feat/PLAT-123-add-member-search

Task without a related issue
<type>/<description>
docs/fix-readme-typos
```

## Workflow

The base branch is `main` unless the project states otherwise;
a `develop` branch merely existing does not change it.
If the project states that it uses `develop` for ongoing work, the base branch is `develop`:
create it from `main` (right after the initial commit in a new repository),
and the project decides how `develop` is released to `main`.
The project also decides how hotfixes and backports reach their target branches.

1. Create a working branch from the base branch.
2. Implement and verify the task.
3. Open a PR targeting the base branch.
4. Merge the PR with a merge commit.
5. Delete the merged working branch.

Only the initial commit that creates `main` may be made directly on `main`;
all later changes reach `main` (and `develop`, if used) through PRs, normally from working branches.
Apart from the initial commit, when asked to commit while on `main` or `develop`,
create a working branch from the base branch first instead of committing there.
If the current working branch's PR is already merged, start a new working branch.

The initial commit contains only the setup files (`README.md`, `AGENTS.md`, and `docs/contributing/git/`),
with the `README.md` title changed to the project's name, and uses this message:

```text
chore(repo): initialize repository
```

Create the remote repository empty, without a generated README, license, or `.gitignore`,
so that this commit is the first one.
When adopting these conventions in a repository that already has history,
add the setup files through a regular PR instead, for example `docs(repo): adopt git conventions`.

## Merging and Cleanup

Merge every PR with a merge commit. Do not use squash merges or rebase merges.
This does not prohibit rebasing locally before the PR.
Delete the working branch and its worktree after it is merged.
