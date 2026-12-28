#!/usr/bin/env bash
#
# metalbear-admin — MetalBear PDS admin CLI (mirrors refpds `pdsadmin`).
#
# Drives MetalBear's XRPC admin endpoints with curl, exactly like the
# reference PDS admin scripts. Reads configuration from a `metalbear.env`
# file (override with METALBEAR_ENV_FILE) or from METALBEAR_* env vars.
#
# Unlike refpds this script does NOT require root.
#
# Subcommands:
#   account list                       List hosted accounts
#   account create <EMAIL> <HANDLE>   Create a new account
#   create-invite-code [useCount]    Mint an invite code (admin)
#   request-crawl [HOST,...]           Ask crawlers/relays to crawl this PDS
#   export-account <DID> <FILE>        Write a migration bundle (tar) for a DID
#
set -o errexit
set -o nounset
set -o pipefail

METALBEAR_ENV_FILE="${METALBEAR_ENV_FILE:-./metalbear.env}"
if [[ -f "${METALBEAR_ENV_FILE}" ]]; then
  # shellcheck source=./metalbear.env
  source "${METALBEAR_ENV_FILE}"
fi

# ---- curl helpers (mirror refpds) ----------------------------------------
function curl_cmd_get {
  curl --fail --silent --show-error "$@"
}

function curl_cmd_post {
  curl --fail --silent --show-error --request POST \
       --header "Content-Type: application/json" "$@"
}

function curl_cmd_post_nofail {
  curl --silent --show-error --request POST \
       --header "Content-Type: application/json" "$@"
}

# Stops unless the DID is well formed and hosted here: the server answers 200
# to a takedown or deletion of a DID it has never heard of.
function require_account {
  : "${METALBEAR_HOSTNAME:?is not set}" "${METALBEAR_ADMIN_PASSWORD:?is not set}"
  if [[ ! "$1" =~ ^did:[a-z0-9]+:[A-Za-z0-9._:%-]+$ ]]; then
    echo "ERROR: not a valid DID" >/dev/stderr
    exit 1
  fi
  if ! curl_cmd_get --user "admin:${METALBEAR_ADMIN_PASSWORD}" --output /dev/null \
      --get --data-urlencode "did=$1" \
      "https://${METALBEAR_HOSTNAME}/xrpc/com.atproto.admin.getAccountInfo"; then
    echo "ERROR: could not find the account $1" >/dev/stderr
    exit 1
  fi
}

COMMAND="${1:-help}"
shift || true

if [[ "${COMMAND}" == "account" ]]; then
  SUBCOMMAND="${1:-}"
  shift || true

  # ---- account list ----
  if [[ "${SUBCOMMAND}" == "list" ]]; then
    if [[ -z "${METALBEAR_HOSTNAME:-}" ]]; then
      echo "ERROR: METALBEAR_HOSTNAME is not set" >/dev/stderr
      exit 1
    fi
    # searchAccounts holds every account, at most 100 to a page. listRepos
    # leaves out accounts that have no repository yet.
    ROWS="$(printf 'Handle\tEmail\tDID')"
    CURSOR=""
    while :; do
      PAGE="$(curl_cmd_get \
        --user "admin:${METALBEAR_ADMIN_PASSWORD}" \
        --get --data-urlencode "limit=100" \
        ${CURSOR:+--data-urlencode "cursor=${CURSOR}"} \
        "https://${METALBEAR_HOSTNAME}/xrpc/com.atproto.admin.searchAccounts")"
      PAGE_ROWS="$(jq --raw-output \
        '.accounts[] | [.handle, .email // "", .did]
         | map(gsub("[\\p{Cc}\\p{Cf}]"; "") | gsub("[\\s\\p{Z}]"; "?")
               | if . == "" then "-" else . end) | @tsv' <<<"${PAGE}")"
      ROWS+="${PAGE_ROWS:+$'\n'${PAGE_ROWS}}"
      NEXT="$(jq --raw-output '.cursor // ""' <<<"${PAGE}")"
      [[ -n "${NEXT}" ]] || break
      if [[ "${NEXT}" == "${CURSOR}" ]]; then
        echo "ERROR: the server repeated a cursor; the list is incomplete" >/dev/stderr
        exit 1
      fi
      CURSOR="${NEXT}"
    done
    # -t rather than --table: the BSD column on macOS has no long options.
    column -t -s $'\t' <<<"${ROWS}"

  # ---- account create ----
  elif [[ "${SUBCOMMAND}" == "create" ]]; then
    EMAIL="${1:-}"
    HANDLE="${2:-}"

    if [[ -z "${EMAIL}" ]]; then
      read -r -p "Enter an email address (e.g. alice@${METALBEAR_HOSTNAME}): " EMAIL
    fi
    if [[ -z "${HANDLE}" ]]; then
      read -r -p "Enter a handle (e.g. alice.${METALBEAR_HOSTNAME}): " HANDLE
    fi

    if [[ -z "${EMAIL}" || -z "${HANDLE}" ]]; then
      echo "ERROR: missing EMAIL and/or HANDLE parameters." >/dev/stderr
      echo "Usage: $0 account create <EMAIL> <HANDLE>" >/dev/stderr
      exit 1
    fi

    PASSWORD="$(openssl rand -base64 30 | tr -d "=+/" | cut -c1-24)"
    INVITE_CODE="$(curl_cmd_post \
      --user "admin:${METALBEAR_ADMIN_PASSWORD}" \
      --data '{"useCount": 1}' \
      "https://${METALBEAR_HOSTNAME}/xrpc/com.atproto.server.createInviteCode" \
      | jq --raw-output '.code')"
    RESULT="$(curl_cmd_post_nofail \
      --data "{\"email\":\"${EMAIL}\", \"handle\":\"${HANDLE}\", \"password\":\"${PASSWORD}\", \"inviteCode\":\"${INVITE_CODE}\"}" \
      "https://${METALBEAR_HOSTNAME}/xrpc/com.atproto.server.createAccount")"

    DID="$(echo "${RESULT}" | jq --raw-output '.did')"
    if [[ "${DID}" != did:* ]]; then
      ERR="$(echo "${RESULT}" | jq --raw-output '.message | tostring | gsub("\\p{Cc}"; "")')"
      echo "ERROR: ${ERR}" >/dev/stderr
      echo "Usage: $0 account create <EMAIL> <HANDLE>" >/dev/stderr
      exit 1
    fi

    echo
    echo "Account created successfully!"
    echo "-----------------------------"
    echo "Handle   : ${HANDLE}"
    echo "DID      : ${DID}"
    echo "Password : ${PASSWORD}"
    echo "-----------------------------"
    echo "Save this password, it will not be displayed again."
    echo

  elif [[ "${SUBCOMMAND}" == "delete" ]]; then
    DID="${1:-}"

    if [[ "${DID}" == "" ]]; then
      echo "ERROR: missing DID parameter." >/dev/stderr
      echo "Usage: $0 account delete <DID>" >/dev/stderr
      exit 1
    fi

    if [[ "${DID}" != did:* ]]; then
      echo "ERROR: DID parameter must start with \"did:\"." >/dev/stderr
      echo "Usage: $0 account delete <DID>" >/dev/stderr
      exit 1
    fi

    require_account "${DID}"

    echo "This action is permanent."
    read -r -p "Are you sure you'd like to delete ${DID}? [y/N] " response
    if [[ ! "${response}" =~ ^([yY][eE][sS]|[yY])$ ]]; then
      exit 0
    fi

    curl_cmd_post \
      --user "admin:${METALBEAR_ADMIN_PASSWORD}" \
      --data "{\"did\": \"${DID}\"}" \
      "https://${METALBEAR_HOSTNAME}/xrpc/com.atproto.admin.deleteAccount" >/dev/null

    echo "${DID} deleted"

  elif [[ "${SUBCOMMAND}" == "takedown" ]]; then
    DID="${1:-}"
    TAKEDOWN_REF="$(date +%s)"

    if [[ "${DID}" == "" ]]; then
      echo "ERROR: missing DID parameter." >/dev/stderr
      echo "Usage: $0 account takedown <DID>" >/dev/stderr
      exit 1
    fi

    if [[ "${DID}" != did:* ]]; then
      echo "ERROR: DID parameter must start with \"did:\"." >/dev/stderr
      echo "Usage: $0 account takedown <DID>" >/dev/stderr
      exit 1
    fi

    require_account "${DID}"

    PAYLOAD="$(cat <<EOF
    {
      "subject": {
        "\$type": "com.atproto.admin.defs#repoRef",
        "did": "${DID}"
      },
      "takedown": {
        "applied": true,
        "ref": "${TAKEDOWN_REF}"
      }
    }
EOF
  )"

    curl_cmd_post \
      --user "admin:${METALBEAR_ADMIN_PASSWORD}" \
      --data "${PAYLOAD}" \
      "https://${METALBEAR_HOSTNAME}/xrpc/com.atproto.admin.updateSubjectStatus" >/dev/null

    echo "${DID} taken down"

  elif [[ "${SUBCOMMAND}" == "untakedown" ]]; then
    DID="${1:-}"

    if [[ "${DID}" == "" ]]; then
      echo "ERROR: missing DID parameter." >/dev/stderr
      echo "Usage: $0 account untakedown <DID>" >/dev/stderr
      exit 1
    fi

    if [[ "${DID}" != did:* ]]; then
      echo "ERROR: DID parameter must start with \"did:\"." >/dev/stderr
      echo "Usage: $0 account untakedown <DID>" >/dev/stderr
      exit 1
    fi

    require_account "${DID}"

    PAYLOAD=$(cat <<EOF
    {
      "subject": {
        "\$type": "com.atproto.admin.defs#repoRef",
        "did": "${DID}"
      },
      "takedown": {
        "applied": false
      }
    }
EOF
  )

    curl_cmd_post \
      --user "admin:${METALBEAR_ADMIN_PASSWORD}" \
      --data "${PAYLOAD}" \
      "https://${METALBEAR_HOSTNAME}/xrpc/com.atproto.admin.updateSubjectStatus" >/dev/null

    echo "${DID} untaken down"

  elif [[ "${SUBCOMMAND}" == "reset-password" ]]; then
    DID="${1:-}"
    PASSWORD="$(openssl rand -base64 30 | tr -d "=+/" | cut -c1-24)"

    if [[ "${DID}" == "" ]]; then
      echo "ERROR: missing DID parameter." >/dev/stderr
      echo "Usage: $0 account reset-password <DID>" >/dev/stderr
      exit 1
    fi

    if [[ "${DID}" != did:* ]]; then
      echo "ERROR: DID parameter must start with \"did:\"." >/dev/stderr
      echo "Usage: $0 account reset-password <DID>" >/dev/stderr
      exit 1
    fi

    require_account "${DID}"

    curl_cmd_post \
      --user "admin:${METALBEAR_ADMIN_PASSWORD}" \
      --data "{ \"did\": \"${DID}\", \"password\": \"${PASSWORD}\" }" \
      "https://${METALBEAR_HOSTNAME}/xrpc/com.atproto.admin.updateAccountPassword" >/dev/null

    echo
    echo "Password reset for ${DID}"
    echo "New password: ${PASSWORD}"
    echo

  else
    echo "Unknown subcommand: account ${SUBCOMMAND}" >/dev/stderr
    exit 1
  fi

elif [[ "${COMMAND}" == "create-invite-code" ]]; then
  USE_COUNT="${1:-1}"
  if [[ -z "${METALBEAR_HOSTNAME:-}" ]]; then
    echo "ERROR: METALBEAR_HOSTNAME is not set" >/dev/stderr
    exit 1
  fi
  curl_cmd_post \
    --user "admin:${METALBEAR_ADMIN_PASSWORD}" \
    --data "{\"useCount\": ${USE_COUNT}}" \
    "https://${METALBEAR_HOSTNAME}/xrpc/com.atproto.server.createInviteCode" \
    | jq --raw-output '.code'

elif [[ "${COMMAND}" == "export-account" ]]; then
  DID="${1:-}"
  OUTPUT_FILE="${2:-}"
  if [[ -z "${DID}" || -z "${OUTPUT_FILE}" ]]; then
    echo "ERROR: export-account requires a DID and an output file." >/dev/stderr
    echo "Usage: $0 export-account <DID> <FILE.tar>" >/dev/stderr
    exit 1
  fi
  if [[ -z "${METALBEAR_HOSTNAME:-}" ]]; then
    echo "ERROR: METALBEAR_HOSTNAME is not set" >/dev/stderr
    exit 1
  fi
  if [[ -z "${METALBEAR_ADMIN_PASSWORD:-}" ]]; then
    echo "ERROR: METALBEAR_ADMIN_PASSWORD is not set" >/dev/stderr
    exit 1
  fi
  # The route returns application/x-tar; write it straight to the requested
  # file. Fail before creating/truncating OUTPUT_FILE if the server refuses.
  TMP_FILE="${OUTPUT_FILE}.partial.$$"
  if curl_cmd_get \
      --user "admin:${METALBEAR_ADMIN_PASSWORD}" \
      --get \
      --data-urlencode "did=${DID}" \
      --output "${TMP_FILE}" \
      "https://${METALBEAR_HOSTNAME}/xrpc/com.atproto.temp.exportAccountBundle"; then
    mv -f "${TMP_FILE}" "${OUTPUT_FILE}"
  else
    rm -f "${TMP_FILE}"
    echo "ERROR: export failed for ${DID}" >/dev/stderr
    exit 1
  fi
  echo "Wrote ${OUTPUT_FILE}"

elif [[ "${COMMAND}" == "request-crawl" ]]; then
  RELAY_HOSTS="${1:-}"
  if [[ -z "${RELAY_HOSTS}" ]]; then
    RELAY_HOSTS="${METALBEAR_CRAWLERS:-}"
  fi
  if [[ -z "${RELAY_HOSTS}" ]]; then
    echo "ERROR: missing RELAY HOST parameter." >/dev/stderr
    echo "Usage: $0 request-crawl <RELAY HOST>[,<RELAY HOST>,...]" >/dev/stderr
    exit 1
  fi
  if [[ -z "${METALBEAR_HOSTNAME:-}" ]]; then
    echo "ERROR: METALBEAR_HOSTNAME is not set" >/dev/stderr
    exit 1
  fi

  for host in ${RELAY_HOSTS//,/ }; do
    echo "Requesting crawl from ${host}"
    if [[ "${host}" != https:* && "${host}" != http:* ]]; then
      host="https://${host}"
    fi
    curl \
      --fail \
      --silent \
      --show-error \
      --request POST \
      --header "Content-Type: application/json" \
      --data "{\"hostname\": \"${METALBEAR_HOSTNAME}\"}" \
      "${host}/xrpc/com.atproto.sync.requestCrawl" >/dev/null
  done
  echo "done"

elif [[ "${COMMAND}" == "rotate-keys" || "${COMMAND}" == "rebuild-repo" || \
       "${COMMAND}" == "sequencer-recover" || "${COMMAND}" == "publish-identity" ]]; then
  # Offline maintenance: open the stores directly, never through the admin API.
  exec "$(dirname "${BASH_SOURCE[0]}")/metalbear-maintenance.sh" \
    "${COMMAND}" "$@"

else
  cat <<'EOF'
MetalBear admin CLI (mirrors refpds `pdsadmin`)

Usage:
  metalbear-admin account list
  metalbear-admin account create <EMAIL> <HANDLE>
  metalbear-admin account delete <DID>
  metalbear-admin account takedown <DID>
  metalbear-admin account untakedown <DID>
  metalbear-admin account reset-password <DID>
  metalbear-admin create-invite-code [useCount]
  metalbear-admin request-crawl [RELAY HOST,...]
  metalbear-admin export-account <DID> <FILE.tar>
  metalbear-admin rotate-keys <DID...>           Offline: republish repo keys
  metalbear-admin rebuild-repo <DID>             Offline: verify + reindex
  metalbear-admin sequencer-recover              Offline: heal firehose tail
  metalbear-admin publish-identity <DID>         Offline: sequence #identity

Offline commands require METALBEAR_DATA and a stopped instance; see
docs/operator-commands.md.

Configuration: sourced from METALBEAR_ENV_FILE (default ./metalbear.env)
or the METALBEAR_* environment variables (METALBEAR_HOSTNAME,
METALBEAR_ADMIN_PASSWORD, METALBEAR_CRAWLERS).
EOF
  exit 1
fi
