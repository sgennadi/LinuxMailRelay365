#!/usr/bin/env bash
# Disposable GitHub Actions VM, no Entra app or real M365 mail.
# RCPT restrictions are checked first; one synthetic DATA message is sent to 127.0.0.1.
set -Eeuo pipefail
source tests/ci_ubuntu_apt.sh
ci_ubuntu_apt_options
export LC_ALL=C DEBIAN_FRONTEND=noninteractive
PORT=46500
UNIT=linuxmailrelay365-sidecar.service
CONF=/etc/linuxmailrelay365/sidecar-postfix
on_exit() {
  rc=$?
  if [ "$rc" -ne 0 ]; then
    timeout --signal=TERM --kill-after=4s 12s sudo journalctl -u "$UNIT" -n 70 --no-pager || true
    timeout --signal=TERM --kill-after=4s 12s sudo postfix -c "$CONF" check || true
  fi
  timeout --signal=TERM --kill-after=4s 12s sudo systemctl stop "$UNIT" >/dev/null 2>&1 || true
  exit "$rc"
}
trap on_exit EXIT
if command -v debconf-set-selections >/dev/null; then
  printf '%s\n' 'postfix postfix/main_mailer_type select Local only' \
     'postfix postfix/mailname string ci.example.test' |
     timeout --signal=TERM --kill-after=4s 15s sudo debconf-set-selections
fi
# Transient Ubuntu mirror outages must not be mistaken for a Postfix defect.
# Keep all 3 attempts but cap total APT time to six minutes so the
# Postfix and rollback tests run before GitHub Actions' 12-minute job limit.
apt_deadline=$((SECONDS + 360))
apt_step() {
  local stage="$1" remaining
  shift
  remaining=$((apt_deadline - SECONDS))
  if ((remaining <= 0)); then
    echo "CI_APT_BUDGET_EXHAUSTED=yes stage=$stage" >&2
    return 124
  fi
  echo "CI_APT_STAGE=$stage remaining_seconds=$remaining"
  timeout --signal=TERM --kill-after=8s "${remaining}s" "$@"
}
installed=no
for attempt in 1 2 3; do
  echo "CI_APT_ATTEMPT=$attempt"
  if apt_step "update-$attempt" sudo apt-get update -qq "${ci_apt_opts[@]}" \
       -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 &&
     apt-cache "${ci_apt_opts[@]}" show postfix >/dev/null 2>&1 &&
     apt_step "install-$attempt" sudo env DEBIAN_FRONTEND=noninteractive \
       apt-get install -y "${ci_apt_opts[@]}" -qq \
       -o DPkg::Lock::Timeout=30 \
       -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 \
       postfix iproute2 openssl; then
    installed=yes
    break
  fi
  if [ "$attempt" -lt 3 ]; then
    echo "CI_APT_TRANSIENT_FAILURE_RETRY=$attempt"
    if ((apt_deadline - SECONDS <= attempt * 6)); then
      echo "CI_APT_BUDGET_EXHAUSTED=yes stage=retry" >&2
      break
    fi
    sleep "$((attempt * 6))"
  fi
done
echo "CI_APT_INSTALL_RESULT=$installed"
if [ "$installed" != yes ] || ! command -v postconf >/dev/null 2>&1; then
  echo 'CI_APT_POSTFIX_INSTALL_FAILED_AFTER_3_ATTEMPTS=yes' >&2
  exit 100
fi
echo "CI_DIRECT_SEND_PHASE=primary_postfix"
sudo postconf -e 'myhostname = direct-send-ci.example.test'
sudo postfix check
sudo systemctl start postfix
sudo systemctl is-active --quiet postfix
primary_before="$(sudo sha256sum /etc/postfix/main.cf /etc/postfix/master.cf)"
primary_queue="$(sudo postconf -h queue_directory)"
installer=linux/install-direct-send-sidecar.sh
echo '=== Fresh Direct Send preflight without Entra app or OAuth identity ==='
sudo bash "$installer" --check-only \
  --smtp-port "$PORT" --mx-host example-org.mail.protection.outlook.com \
  --accepted-domain example.org --fixed-sender alerts@example.org |
  tee /tmp/lmr365-direct-send-preflight.txt
grep -Fx 'DIRECT_SEND_PREFLIGHT=inputs_valid_only' /tmp/lmr365-direct-send-preflight.txt
grep -Fx 'CHANGES_APPLIED=no' /tmp/lmr365-direct-send-preflight.txt
if sudo bash "$installer" --apply \
  --smtp-port "$PORT" --mx-host example-org.mail.protection.outlook.com \
  --accepted-domain example.org --fixed-sender alerts@example.org; then
  echo 'SECURITY ERROR: unacknowledged tenant domain was installed' >&2; exit 1
fi
# TCP/25 is a valid explicit choice, but MUST be rejected on this host
# because the primary Postfix is active and owns its mail flow.
sudo bash "$installer" --check-only \
  --smtp-port 25 --mx-host example-org.mail.protection.outlook.com \
  --accepted-domain example.org --fixed-sender alerts@example.org \
  | grep -Fxq 'DIRECT_SEND_CUSTOM_PORT=25'
if sudo bash "$installer" --apply --confirm-accepted-domain TENANT_DOMAIN_CHECKED \
  --smtp-port 25 --mx-host example-org.mail.protection.outlook.com \
  --accepted-domain example.org --fixed-sender alerts@example.org; then
  echo 'SECURITY ERROR: TCP25 preflight stole active primary MTA' >&2; exit 1
fi
echo '=== Install fresh private Direct Send on TCP 46500 ==='
sudo bash "$installer" --apply --confirm-accepted-domain TENANT_DOMAIN_CHECKED \
  --smtp-port "$PORT" --mx-host example-org.mail.protection.outlook.com \
  --accepted-domain example.org --fixed-sender alerts@example.org |
  tee /tmp/lmr365-direct-send-installed.txt
grep -Fx 'DIRECT_SEND_SIDECAR_INSTALLED=yes' /tmp/lmr365-direct-send-installed.txt
grep -Fx 'PRIMARY_POSTFIX_CONFIG_UNCHANGED=yes' /tmp/lmr365-direct-send-installed.txt
grep -Fx 'MICROSOFT365_DELIVERY_VERIFIED=no' /tmp/lmr365-direct-send-installed.txt
sudo systemctl is-active --quiet "$UNIT"
test "$(sudo postconf -c "$CONF" -h queue_directory)" = /var/spool/linuxmailrelay365-sidecar
test "$(sudo postconf -c "$CONF" -h inet_interfaces)" = 127.0.0.1
test "$(sudo postconf -c "$CONF" -h default_transport)" = \
  'smtp:[example-org.mail.protection.outlook.com]:25'
test "$(sudo postconf -c "$CONF" -h smtp_tls_security_level)" = secure
test "$(sudo postconf -c "$CONF" -h smtp_tls_secure_cert_match)" = nexthop
test "$(sudo postconf -c "$CONF" -h local_header_rewrite_clients)" = static:all
# Exercise Postfix's POSIX regexp parser rather than only a Python approximation.
sender_map="regexp:$CONF/eop-fixed-sender.regexp"
test "$(sudo postmap -q alerts@example.org "$sender_map")" = OK
for forbidden in different@example.org 'alerts+ci@example.org'     alerts@example.org.attacker.invalid; do
  answer="$(sudo postmap -q "$forbidden" "$sender_map" || true)"
  test -z "$answer" || {
    echo 'SECURITY ERROR: unexpected fixed sender map match' >&2; exit 1;
  }
done
echo 'FRESH_FIXED_SENDER_POSTMAP_EXACT_MATCH=PASS'
echo '=== Read-only installed sidecar audit against real Postfix ==='
sudo python3 linux/installed-sidecar-audit.py --smtp-port "$PORT" --no-live-probe |
  tee /tmp/lmr365-eop-sidecar-audit.txt
grep -Fx 'SMTP_RELAY_RESTRICTIONS=private_clients' /tmp/lmr365-eop-sidecar-audit.txt
grep -Fx 'SMTP_FIXED_SENDER_MAP=exact_postmap_verified' /tmp/lmr365-eop-sidecar-audit.txt
grep -Fx 'SMTP_HEADER_SENDER_REWRITE=all_clients' /tmp/lmr365-eop-sidecar-audit.txt
grep -Fx 'SMTP_SECURITY_RESULT=private_unauthenticated_not_public_safe' /tmp/lmr365-eop-sidecar-audit.txt
grep -Fx 'PUBLIC_INTERNET_ACCESS_VERIFIED=no' /tmp/lmr365-eop-sidecar-audit.txt
test "$(sudo postconf -c "$CONF" -h smtpd_relay_restrictions)" = \
  'permit_mynetworks, reject'
sudo test ! -e /etc/linuxmailrelay365/sidecar-identity/app.json
test "$(sudo sha256sum /etc/postfix/main.cf /etc/postfix/master.cf)" = "$primary_before"
test "$(sudo postconf -h queue_directory)" = "$primary_queue"
python3 - "$PORT" <<'PY'
import smtplib,sys,time
port=int(sys.argv[1])
last=None
for attempt in range(20):
    try:
        with smtplib.SMTP('127.0.0.1',port,timeout=6) as smtp:
            code,_=smtp.ehlo('new-direct-send-ci.invalid')
            assert code==250
            code,_=smtp.mail('alerts@example.org')
            assert code==250
            code,_=smtp.rcpt('valid@example.org')
            assert code==250, 'Internal recipient rejected '+str(code)
            smtp.rset()
            code,_=smtp.mail('alerts@example.org')
            assert code==250
            code,_=smtp.rcpt('external@gmail.com')
            assert code>=500, 'External RCPT accepted '+str(code)
            smtp.rset()
            code,_=smtp.mail('spoof@invalid.example')
            if code<500:
                code,_=smtp.rcpt('valid@example.org')
            assert code>=500, 'Spoof sender accepted '+str(code)
            smtp.rset()
            code,_=smtp.mail('different@example.org')
            if code<500:
                code,_=smtp.rcpt('valid@example.org')
            assert code>=500, 'Same-domain non-approved MAIL FROM accepted '+str(code)
            smtp.rset()
            code,_=smtp.mail('alerts+tag@example.org')
            if code<500:
                code,_=smtp.rcpt('valid@example.org')
            assert code>=500, 'Plus-address variation of approved sender accepted '+str(code)
        break
    except (OSError,smtplib.SMTPException,AssertionError) as err:
        last=str(err)[:120]
        time.sleep(.25)
else:
    raise AssertionError('Direct Send SMTP policy failed: '+str(last))
print('FRESH_DIRECT_SEND_LOCAL_RCPT_POLICY=PASS')
print('MAIL_DATA_SENT=no')
PY
echo '=== Direct Send: full local SMTP DATA to loopback SMTP sink, no external recipient ==='
bash tests/smoke_local_postfix_delivery.sh "$PORT"
sudo systemctl is-active --quiet "$UNIT"
test "$(sudo sha256sum /etc/postfix/main.cf /etc/postfix/master.cf)" = "$primary_before"
test "$(sudo postconf -h queue_directory)" = "$primary_queue"
echo '=== Isolated systemd service cold start, no OS reboot ==='
sudo systemctl stop "$UNIT"
sudo systemctl start "$UNIT"
sudo systemctl is-active --quiet "$UNIT"
test "$(sudo sha256sum /etc/postfix/main.cf /etc/postfix/master.cf)" = "$primary_before"
sudo postfix -c "$CONF" check
echo '=== Run actual isolated config backup+offline restore on disposable Actions VM ==='
bash tests/smoke_scoped_recovery.sh "$PORT"
echo 'FRESH_DIRECT_SEND_NO_OAUTH_UBUNTU_SMOKE=PASS'
