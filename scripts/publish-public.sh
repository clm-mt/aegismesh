#!/usr/bin/env bash
# Publish the current HEAD as one new commit on github.com/clm-mt/keywitness (public).
# Private history (author e-mail, internal planning notes) is not published.
set -euo pipefail
REPO=${PUBLIC_REPO:-clm-mt/keywitness}
MSG=${1:?usage: publish-public.sh "commit message"}
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
gh repo clone "$REPO" "$W/pub" -- -q
find "$W/pub" -mindepth 1 -maxdepth 1 ! -name .git -exec rm -rf {} +
git archive HEAD | tar -x -C "$W/pub"
rm -f "$W/pub"/reports/plan-agent-prompt-*.md
if git -C "$W/pub" ls-files --others --cached | grep -iE '(^|/)(public-secrets|secrets)/|\.key$|\.env$'; then
  echo "refusing: secret-looking paths in snapshot" >&2; exit 1
fi
ID=$(gh api user --jq .id); LOGIN=$(gh api user --jq .login)
cd "$W/pub" && git add -A
git -c user.name="$(git -C "$OLDPWD" config user.name)" -c user.email="${ID}+${LOGIN}@users.noreply.github.com" \
  commit -q -m "$MSG" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>" && git push -q origin main
echo "published $(git rev-parse --short HEAD) to $REPO"
