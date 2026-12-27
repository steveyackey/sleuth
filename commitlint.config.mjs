// Conventional Commits, enforced in CI (.github/workflows/ci.yml) and locally by
// .githooks/commit-msg. release-please turns them into the changelog and next version.
// Before 1.0: fix: and feat: → patch, feat!: or "BREAKING CHANGE:" → minor.
export default {
  extends: ['@commitlint/config-conventional'],
  rules: {
    // Bodies carry explanations and trailers (Co-Authored-By); don't wrap-police them.
    'body-max-line-length': [0],
    'footer-max-line-length': [0],
  },
};
