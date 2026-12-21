# Git Conventions

- [Branch rules](branches.md)
- [Commit rules](commits.md)
- [PRs and issues](pull-requests.md)

## Applicability

These conventions are defaults.
Other written policy in the project (for example a CONTRIBUTING file or a maintainer's instruction)
and its branch protection settings take precedence over these files,
for example a different default branch name, a required merge method, or release branches.

They apply to branches, commits, and PRs created after a repository adopts them.
Do not rewrite existing history, and do not ask external contributors to rewrite their commits
or rename their branches; maintainers may edit a PR title before merging.

When setting up bots such as Dependabot and Renovate, configure them to follow these conventions
as far as their settings allow, and accept what they cannot be configured to follow.
