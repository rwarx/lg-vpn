#!/bin/sh
# LG VPN network rollback.
#
# Restores the network configuration captured before the tunnel was applied.
# Safe to run when the service is running, dead or half-started: the routing
# journal is the single source of truth.
set -u

BASE=${LGVPN_BASE:-/var/lib/lgvpn}
SELF_DIR=$(cd "$(dirname "$0")" && pwd)

say() { echo "==> $*"; }
warn() { echo "ВНИМАНИЕ: $*" >&2; }

if [ "$(id -u 2>/dev/null)" != "0" ]; then
  echo "ОШИБКА: нужны права root" >&2
  exit 1
fi

BIN="$BASE/bin/lgvpnd"
if [ ! -x "$BIN" ] && [ -x "$SELF_DIR/bin/lgvpnd" ]; then
  BIN="$SELF_DIR/bin/lgvpnd"
fi
if [ ! -x "$BIN" ]; then
  echo "ОШИБКА: lgvpnd не найден — нечем восстановить маршрутизацию." >&2
  echo "        Восстановите DNS вручную: cp $BASE/resolv.conf.lgvpn-backup /etc/resolv.conf" >&2
  exit 1
fi

say "Остановка службы (если запущена)"
"$BIN" -stop >/dev/null 2>&1 || true

say "Откат маршрутизации"
"$BIN" -rollback
rc=$?

if [ -f "$BASE/resolv.conf.lgvpn-backup" ]; then
  if grep -q 'managed by lgvpn' /etc/resolv.conf 2>/dev/null; then
    say "Восстановление /etc/resolv.conf"
    cp -f "$BASE/resolv.conf.lgvpn-backup" /etc/resolv.conf 2>/dev/null || warn "не удалось восстановить resolv.conf"
  fi
fi

say "Проверка сети"
if ip route show default 2>/dev/null | grep -q .; then
  ip route show default
else
  warn "маршрут по умолчанию отсутствует — перезагрузите телевизор"
fi
if grep -q 'managed by lgvpn' /etc/resolv.conf 2>/dev/null; then
  warn "в /etc/resolv.conf остались строки lgvpn"
fi

if [ "$rc" = "0" ]; then
  echo "Готово: сетевая конфигурация восстановлена."
else
  echo "Откат завершился с ошибкой ($rc). Перезагрузка телевизора вернёт сеть." >&2
fi
exit "$rc"
