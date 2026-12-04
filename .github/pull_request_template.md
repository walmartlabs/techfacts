## Summary

<!-- 1-3 sentences: what changed and why. Link the issue if applicable. -->

Closes #

## Changes

<!-- Bullet list of specific modifications. Be precise: file names, function names, model fields. -->

-

## Type of Change

<!-- Check all that apply -->

- [ ] `feat` - New feature or capability
- [ ] `fix` - Bug fix
- [ ] `docs` - Documentation only
- [ ] `test` - Test additions or updates
- [ ] `refactor` - Code restructuring (no behavior change)
- [ ] `chore` - Build, tooling, or dependency update
- [ ] `ci` - CI/CD configuration
- [ ] `breaking` - Backward-incompatible change (describe below)

## Breaking Changes

<!-- If checked above, describe what breaks and the migration path. Otherwise delete this section. -->

N/A

## Testing

<!-- How did you verify these changes? Include commands, test names, or manual verification steps. -->

- [ ] `pytest -v -m "not integration"` passes
- [ ] `ruff check src/ tests/` passes
- [ ] New/changed code has test coverage

## Schema Impact

<!-- If this PR modifies Pydantic models in src/techfacts/models/, answer these: -->
<!-- Otherwise delete this section. -->

- **Models changed:**
- **Fields added/removed/renamed:**
- **Serialization impact (by_alias output):**
- **JSON Schema regenerated:** Yes / No / N/A

## Reviewer Notes

<!-- Anything reviewers should focus on, known limitations, or follow-up work planned. -->

## Checklist

- [ ] Commits follow [Conventional Commits](https://www.conventionalcommits.org/) format
- [ ] Branch is rebased on latest `main`
- [ ] Copyright header present on all new `.py` files
- [ ] No secrets, credentials, or internal URLs in any file
- [ ] Documentation updated if behavior changed
- [ ] `AGENTS.md` updated if architecture or standards changed
