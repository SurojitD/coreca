#!/usr/bin/env bash

set -Eeuo pipefail

# ---------------------------------------------------------------------------
# Local step-ca PKI smoke test
#
# Validates:
#   1. CA health
#   2. Private-key generation
#   3. CSR generation
#   4. Certificate issuance
#   5. Certificate-chain validation
#   6. Certificate renewal
#   7. Original certificate revocation
#   8. Rejection of renewal after revocation
#
# Generated files are placed in clients/demo/smoke-test and are ignored by Git.
# ---------------------------------------------------------------------------

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

CA_URL="${CA_URL:-https://localhost:9000}"
ROOT_CERT="${REPO_ROOT}/infrastructure/step-ca/data/certs/root_ca.crt"
INTERMEDIATE_CERT="${REPO_ROOT}/infrastructure/step-ca/data/certs/intermediate_ca.crt"
PASSWORD_FILE="${REPO_ROOT}/infrastructure/step-ca/secrets/password.txt"

PROVISIONER="${PROVISIONER:-pki-admin}"
COMMON_NAME="${COMMON_NAME:-smoke-client.local}"
DNS_SAN="${DNS_SAN:-smoke-client.local}"
URI_SAN="${URI_SAN:-spiffe://local-pki/smoke-client}"

OUTPUT_DIR="${REPO_ROOT}/clients/demo/smoke-test"

PRIVATE_KEY="${OUTPUT_DIR}/smoke-client.key"
CSR_FILE="${OUTPUT_DIR}/smoke-client.csr"
ORIGINAL_CERT="${OUTPUT_DIR}/smoke-client-original.crt"
RENEWED_CERT="${OUTPUT_DIR}/smoke-client-renewed.crt"
INVALID_CERT="${OUTPUT_DIR}/should-not-exist.crt"

TOKEN=""

log() {
  printf '\n[%s] %s\n' "$(date -u +'%Y-%m-%dT%H:%M:%SZ')" "$1"
}

pass() {
  printf 'PASS: %s\n' "$1"
}

fail() {
  printf 'FAIL: %s\n' "$1" >&2
  exit 1
}

cleanup() {
  TOKEN=""
  unset TOKEN || true
}

trap cleanup EXIT

require_command() {
  local command_name="$1"

  if ! command -v "${command_name}" >/dev/null 2>&1; then
    fail "Required command is not installed: ${command_name}"
  fi
}

require_file() {
  local file_path="$1"

  if [[ ! -f "${file_path}" ]]; then
    fail "Required file does not exist: ${file_path}"
  fi
}

log "Checking required commands"

require_command docker
require_command step
require_command openssl

pass "Required commands are available"

log "Checking required CA files"

require_file "${ROOT_CERT}"
require_file "${INTERMEDIATE_CERT}"
require_file "${PASSWORD_FILE}"

pass "Required CA files are available"

log "Checking step-ca container status"

if ! docker compose \
  --project-directory "${REPO_ROOT}" \
  ps --status running step-ca \
  | grep -q "step-ca"; then
  fail "step-ca container is not running"
fi

pass "step-ca container is running"

log "Checking CA health"

step ca health \
  --ca-url "${CA_URL}" \
  --root "${ROOT_CERT}" \
  >/dev/null

pass "step-ca health check succeeded"

log "Preparing clean smoke-test directory"

rm -rf "${OUTPUT_DIR}"
mkdir -p "${OUTPUT_DIR}"

log "Generating EC P-256 private key"

openssl ecparam \
  -name prime256v1 \
  -genkey \
  -noout \
  -out "${PRIVATE_KEY}"

chmod 600 "${PRIVATE_KEY}"

require_file "${PRIVATE_KEY}"
pass "Private key generated"

log "Generating certificate signing request"

openssl req \
  -new \
  -sha256 \
  -key "${PRIVATE_KEY}" \
  -out "${CSR_FILE}" \
  -subj "/C=US/ST=California/L=San Francisco/O=Local PKI Lab/OU=Smoke Test/CN=${COMMON_NAME}" \
  -addext "subjectAltName=DNS:${DNS_SAN},URI:${URI_SAN}"

require_file "${CSR_FILE}"

if ! openssl req \
  -in "${CSR_FILE}" \
  -noout \
  -verify \
  >/dev/null 2>&1; then
  fail "CSR signature verification failed"
fi

pass "CSR generated and signature verified"

log "Generating short-lived issuance token"

TOKEN="$(
  step ca token "${COMMON_NAME}" \
    --ca-url "${CA_URL}" \
    --root "${ROOT_CERT}" \
    --san "${DNS_SAN}" \
    --san "${URI_SAN}" \
    --provisioner "${PROVISIONER}" \
    --provisioner-password-file "${PASSWORD_FILE}"
)"

if [[ -z "${TOKEN}" ]]; then
  fail "Issuance token was empty"
fi

pass "Issuance token generated"

log "Issuing original certificate"

step ca sign \
  "${CSR_FILE}" \
  "${ORIGINAL_CERT}" \
  --ca-url "${CA_URL}" \
  --root "${ROOT_CERT}" \
  --token "${TOKEN}"

TOKEN=""
unset TOKEN

require_file "${ORIGINAL_CERT}"
pass "Original certificate issued"

log "Validating original certificate chain"

openssl verify \
  -CAfile "${ROOT_CERT}" \
  -untrusted "${INTERMEDIATE_CERT}" \
  "${ORIGINAL_CERT}"

pass "Original certificate chain is valid"

log "Checking original certificate constraints"

CERTIFICATE_TEXT="$(
  openssl x509 \
    -in "${ORIGINAL_CERT}" \
    -noout \
    -text
)"

if grep -q "CA:TRUE" <<< "${CERTIFICATE_TEXT}"; then
  fail "Original certificate unexpectedly has CA privileges"
fi

if grep -q "Certificate Sign" <<< "${CERTIFICATE_TEXT}"; then
  fail "Original certificate unexpectedly permits certificate signing"
fi

if grep -q "CRL Sign" <<< "${CERTIFICATE_TEXT}"; then
  fail "Original certificate unexpectedly permits CRL signing"
fi

pass "Original certificate has no CA signing privileges"

log "Checking original certificate SAN values"

CERTIFICATE_SANS="$(
  openssl x509 \
    -in "${ORIGINAL_CERT}" \
    -noout \
    -ext subjectAltName
)"

if [[ "${CERTIFICATE_SANS}" != *"DNS:${DNS_SAN}"* ]]; then
  fail "Expected DNS SAN is missing"
fi

if [[ "${CERTIFICATE_SANS}" != *"URI:${URI_SAN}"* ]]; then
  fail "Expected URI SAN is missing"
fi

pass "Original certificate contains expected SAN values"

log "Renewing original certificate"

step ca renew \
  "${ORIGINAL_CERT}" \
  "${PRIVATE_KEY}" \
  --ca-url "${CA_URL}" \
  --root "${ROOT_CERT}" \
  --out "${RENEWED_CERT}" \
  --force

require_file "${RENEWED_CERT}"
pass "Certificate renewed"

log "Validating renewed certificate chain"

openssl verify \
  -CAfile "${ROOT_CERT}" \
  -untrusted "${INTERMEDIATE_CERT}" \
  "${RENEWED_CERT}"

pass "Renewed certificate chain is valid"

log "Comparing original and renewed serial numbers"

ORIGINAL_SERIAL="$(
  openssl x509 \
    -in "${ORIGINAL_CERT}" \
    -noout \
    -serial \
  | cut -d= -f2
)"

RENEWED_SERIAL="$(
  openssl x509 \
    -in "${RENEWED_CERT}" \
    -noout \
    -serial \
  | cut -d= -f2
)"

if [[ -z "${ORIGINAL_SERIAL}" || -z "${RENEWED_SERIAL}" ]]; then
  fail "Could not read certificate serial numbers"
fi

if [[ "${ORIGINAL_SERIAL}" == "${RENEWED_SERIAL}" ]]; then
  fail "Original and renewed certificates have the same serial number"
fi

printf 'Original serial: %s\n' "${ORIGINAL_SERIAL}"
printf 'Renewed serial:  %s\n' "${RENEWED_SERIAL}"

pass "Renewed certificate has a different serial number"

log "Revoking original certificate using certificate-based authentication"

step ca revoke \
  --ca-url "${CA_URL}" \
  --root "${ROOT_CERT}" \
  --cert "${ORIGINAL_CERT}" \
  --key "${PRIVATE_KEY}" \
  --reason "Automated PKI smoke-test revocation" \
  --reasonCode KeyCompromise

pass "Original certificate revoked"

log "Confirming revoked certificate cannot renew"

rm -f "${INVALID_CERT}"

if step ca renew \
  "${ORIGINAL_CERT}" \
  "${PRIVATE_KEY}" \
  --ca-url "${CA_URL}" \
  --root "${ROOT_CERT}" \
  --out "${INVALID_CERT}" \
  --force \
  >/dev/null 2>&1; then

  rm -f "${INVALID_CERT}"
  fail "Revoked certificate unexpectedly renewed"
fi

if [[ -f "${INVALID_CERT}" ]]; then
  rm -f "${INVALID_CERT}"
  fail "Failed renewal unexpectedly created an output certificate"
fi

pass "Renewal of revoked certificate was rejected"

log "Confirming renewed successor remains cryptographically valid"

openssl verify \
  -CAfile "${ROOT_CERT}" \
  -untrusted "${INTERMEDIATE_CERT}" \
  "${RENEWED_CERT}"

pass "Renewed successor remains valid"

printf '\n'
printf '============================================================\n'
printf 'PKI SMOKE TEST PASSED\n'
printf '============================================================\n'
printf 'Original certificate: %s\n' "${ORIGINAL_CERT}"
printf 'Renewed certificate:  %s\n' "${RENEWED_CERT}"
printf 'Original serial:      %s\n' "${ORIGINAL_SERIAL}"
printf 'Renewed serial:       %s\n' "${RENEWED_SERIAL}"
printf '============================================================\n'
