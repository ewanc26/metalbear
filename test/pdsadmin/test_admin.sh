#!/usr/bin/env bash
#
# pdsadmin/metalbear-admin.sh against a stub curl, so it needs no server and no
# network. Needs bash, jq, openssl and column.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
ADMIN="$PWD/pdsadmin/metalbear-admin.sh"
for tool in jq openssl column; do
  command -v "$tool" >/dev/null || { echo "SKIP: $tool is not installed"; exit 77; }
done

T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
pass=0
ok() { pass=$((pass + 1)); echo "ok - $*"; }
die() { echo "not ok - $*" >&2; cat "$T/out" >&2 || true; exit 1; }

mkdir "$T/bin"
cat >"$T/bin/curl" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$STUB_DIR/calls"
case "$*" in
  *did:plc:missing*getAccountInfo) exit 22 ;;
  *cursor=did:plc:one*searchAccounts) cat "$STUB_DIR/page2" ;;
  *searchAccounts) cat "$STUB_DIR/page1" ;;
  *createInviteCode) echo '{"code":"invite"}' ;;
  *createAccount) cat "$STUB_DIR/refusal" ;;
esac
STUB
chmod +x "$T/bin/curl"

run() {
  : >"$T/calls"
  env PATH="$T/bin:$PATH" STUB_DIR="$T" METALBEAR_ENV_FILE=/dev/null \
    METALBEAR_HOSTNAME=pds.invalid METALBEAR_ADMIN_PASSWORD=test-admin \
    bash "$ADMIN" "$@" >"$T/out" 2>&1
}
called() { grep -qF -- "$1" "$T/calls"; }
quiet() { [[ ! -s "$T/calls" ]]; }

DID=did:plc:abc123
ROUTE=https://pds.invalid/xrpc/com.atproto.admin

for command in takedown untakedown reset-password; do
  run account "$command" "$DID" </dev/null || die "account $command refused a DID"
  called "$DID" || die "account $command sent no DID"
  ok "account $command sends the DID"
done
run account takedown "$DID" && called "$ROUTE.updateSubjectStatus" &&
  called '"applied": true' || die "takedown payload"
run account untakedown "$DID" && called "$ROUTE.updateSubjectStatus" &&
  called '"applied": false' || die "untakedown payload"
run account reset-password "$DID" && called "$ROUTE.updateAccountPassword" ||
  die "reset-password route"
ok "takedown, untakedown and reset-password call their routes"

run account delete "$DID" <<<n || die "a declined delete should exit 0"
! called deleteAccount || die "a declined delete sent the request"
ok "delete answered n sends nothing"
run account delete "$DID" <<<y || die "account delete refused a DID"
called "$ROUTE.deleteAccount" && called "\"did\": \"$DID\"" || die "delete payload"
ok "delete answered y sends the request"

for command in delete takedown untakedown reset-password; do
  ! run account "$command" </dev/null || die "account $command ran with no DID"
  quiet || die "account $command with no DID sent a request"
  ! run account "$command" alice.invalid </dev/null ||
    die "account $command ran with a handle"
  quiet || die "account $command with a handle sent a request"
done
ok "a missing or non-DID argument is refused"

for command in delete takedown untakedown reset-password; do
  ! run account "$command" did:plc:missing <<<y ||
    die "account $command reported success for an unknown DID"
  [[ "$(wc -l <"$T/calls")" -eq 1 ]] || die "account $command acted on an unknown DID"
  ! run account "$command" 'did:plc:a", "did": "did:plc:b' <<<y ||
    die "account $command accepted a malformed DID"
  quiet || die "account $command sent a malformed DID"
done
ok "an unknown or malformed DID is refused before anything changes"

printf '%s' '{"accounts":[{"did":"did:plc:one","handle":"one.test","email":"one@example.com"}],"cursor":"did:plc:one"}' >"$T/page1"
printf '%s' '{"accounts":[{"did":"did:plc:two","handle":"two.test"}]}' >"$T/page2"
run account list || die "account list failed"
grep -q 'one.test.*one@example.com.*did:plc:one' "$T/out" &&
  grep -q 'two.test.*did:plc:two' "$T/out" || die "a page is missing"
[[ "$(wc -l <"$T/out")" -eq 3 ]] || die "expected a header and two rows"
ok "account list follows the cursor"

# A server that keeps handing back the same cursor must not loop for ever.
printf '%s' '{"accounts":[],"cursor":"did:plc:one"}' >"$T/page2"
! run account list || die "a truncated list should not exit 0"
[[ "$(wc -l <"$T/calls")" -eq 2 ]] || die "a repeated cursor was followed"
ok "account list stops on a repeated cursor"

printf '%s' '{"accounts":[{"did":"did:plc:one","handle":"one.test","email":"a\u001b]0;x\u0007\u009b2J\u007f@example.com"}]}' >"$T/page1"
run account list || die "account list failed"
[[ -z "$(LC_ALL=C tr -d '\n -~' <"$T/out")" ]] || die "account list printed control bytes"
grep -q 'a]0;x2J@example.com' "$T/out" || die "account list lost printable text"
ok "account list strips control characters"

# An email is free text, so it must not be able to stand in another column.
printf '%s' '{"accounts":[{"did":"did:plc:one","handle":"one.test","email":"a@b.c   did:plc:two\u202e"},{"did":"did:plc:three","handle":"three.test"}]}' >"$T/page1"
run account list || die "account list failed"
[[ "$(awk 'NR > 1 { print NF, $NF }' "$T/out")" == $'3 did:plc:one\n3 did:plc:three' ]] ||
  die "a row does not have exactly three columns"
! grep -q $'\xe2\x80\xae' "$T/out" || die "a direction override was printed"
ok "account list keeps each value in its own column"

printf '%s' '{"error":"InvalidRequest","message":"no\u001b[2J thanks"}' >"$T/refusal"
! run account create a@example.com a.pds.invalid || die "a refused create succeeded"
grep -q 'ERROR: no\[2J thanks' "$T/out" || die "create printed the message unfiltered"
ok "account create strips control characters from the refusal"

echo "PASS: $pass checks"
