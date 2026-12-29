# Contributing to secvix

Thank you for your interest in secvix. **Pull requests are welcome** —
bug fixes, new evaluators/probes, documentation, and tests alike.

## Workflow

1. Fork the repository (or create a branch if you are a collaborator).
2. Make your change, with tests for any behaviour change.
3. Open a **pull request** against `main` and make sure CI is green.
4. Wait for review. **Only the maintainer ([@khushwant666](https://github.com/khushwant666)) merges** pull requests into `main`.

Direct pushes to `main` are restricted by branch protection, and
`.github/CODEOWNERS` requires maintainer review.

## Development

```bash
npm ci
npm run typecheck
npm run lint
npm test
npm run build
```

## Commits

- Use clear, conventional commit messages (`feat:`, `fix:`, `docs:`, `chore:`, etc.).
- Do not add `Co-authored-by` lines for automated tools unless the maintainer requests it.
- Update `CHANGELOG.md` for user-visible changes.

## Security issues

Do not open a public issue or PR for a vulnerability in secvix itself —
see [SECURITY.md](./SECURITY.md).
