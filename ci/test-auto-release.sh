#!/bin/sh
set -eu

script="$PWD/scripts/auto-release.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git init -q --bare "$tmp/origin.git"
git init -q -b main "$tmp/work"
cd "$tmp/work"
git remote add origin "$tmp/origin.git"
for n in 1 2 3 4; do
    printf 'commit refs/heads/main\ncommitter Fixture <test@example.org> %s +0000\ndata 1\n%s\n' "$n" "$n"
done | git fast-import --quiet
git tag v0.6.9 HEAD~3
git tag v0.6.10 HEAD~3
git tag v1.0.0-rc.1 HEAD~3
git push -q --tags origin main
GITHUB_SHA=$(git rev-parse HEAD~1)
export GITHUB_SHA

cat > "$tmp/gh" <<'EOF'
#!/bin/sh
case "$1" in
    release) [ "$*" = "release view v0.6.11" ] && [ -f published ] ;;
    workflow) echo "$*" >> dispatches ;;
    *) exit 1 ;;
esac
EOF
chmod +x "$tmp/gh"
export PATH="$tmp:$PATH"

sh "$script"
[ "$(git --git-dir="$tmp/origin.git" rev-parse refs/tags/v0.6.11)" = "$GITHUB_SHA" ]
# Retry a failed dispatch, then rerun after publication.
sh "$script"
touch published
sh "$script"
# A late rerun must not assign a higher version to older code.
GITHUB_SHA=$(git rev-parse HEAD~2) sh "$script"
expected='workflow run release.yml --ref v0.6.11 -f version=v0.6.11'
[ "$(cat dispatches)" = "$expected
$expected" ]
