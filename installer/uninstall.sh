#!/bin/sh
# LG VPN service uninstaller.
#
# Removes the background service and its boot hook. The TV UI app is left in
# place unless --with-app is given (uninstalling the app is best done from the
# launcher or Homebrew Channel). Network settings are restored first.
set -u

BASE=${LGVPN_BASE:-/var/lib/lgvpn}
INITD=${LGVPN_INITD:-/var/lib/webosbrew/init.d}
WITH_APP=0

for arg in "$@"; do
  case "$arg" in
    --with-app) WITH_APP=1 ;;
    --help|-h)
      echo "usage: $0 [--with-app]"
      exit 0
      ;;
  esac
done

say() { echo "==> $*"; }
warn() { echo "ВНИМАНИЕ: $*" >&2; }

[ "$(id -u 2>/dev/null)" = "0" ] || { echo "ОШИБКА: нужны права root" >&2; exit 1; }

say "Остановка службы"
if [ -x "$BASE/bin/lgvpnd" ]; then
  "$BASE/bin/lgvpnd" -stop >/dev/null 2>&1 || true
  "$BASE/bin/lgvpnd" -rollback >/dev/null 2>&1 || true
fi
if [ -x "$BASE/bin/lgvpnctl" ]; then
  "$BASE/bin/lgvpnctl" stop >/dev/null 2>&1 || true
fi

say "Удаление автозапуска"
rm -f "$INITD/lgvpn" 2>/dev/null || warn "не удалось удалить $INITD/lgvpn"

say "Восстановление DNS"
if [ -f "$BASE/resolv.conf.lgvpn-backup" ]; then
  cp -f "$BASE/resolv.conf.lgvpn-backup" /etc/resolv.conf 2>/dev/null || warn "не удалось восстановить /etc/resolv.conf"
  if grep -q 'managed by lgvpn' /etc/resolv.conf 2>/dev/null; then
    warn "в /etc/resolv.conf остались строки lgvpn — проверьте вручную"
  fi
fi

say "Удаление файлов службы"
rm -rf "$BASE" || warn "не удалось полностью удалить $BASE"

if [ "$WITH_APP" = "1" ]; then
  say "Удаление приложения"
  if command -v luna-send-pub >/dev/null 2>&1; then
    luna-send-pub -i 'luna://com.webos.appInstallService/dev/remove' '{"id":"com.lgvpn.app"}' >/dev/null 2>&1 \
      || warn "приложение не удалено автоматически, удалите его из списка приложений"
  else
    warn "luna-send-pub не найден, удалите приложение из списка приложений"
  fi
fi

say "Готово"
echo "Служба удалена, сетевые настройки восстановлены."
echo "SSH и Homebrew Channel не изменялись."
