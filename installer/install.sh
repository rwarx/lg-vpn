#!/bin/sh
# LG VPN service installer.
#
# Installs the daemon, the VPN engine, the supervisor and the Homebrew boot
# hook. Works both from the dist/ directory and from the installed app bundle
# (service/install.sh) — in both cases binaries live in a sibling bin/ folder.
#
# It never replaces system libraries, never edits the root filesystem and
# never disables SSH or Homebrew.
set -u

BASE=${LGVPN_BASE:-/var/lib/lgvpn}
INITD=${LGVPN_INITD:-/var/lib/webosbrew/init.d}
SELF_DIR=$(cd "$(dirname "$0")" && pwd)
SRC="$SELF_DIR/bin"
START=1

for arg in "$@"; do
  case "$arg" in
    --no-start) START=0 ;;
    --help|-h)
      echo "usage: $0 [--no-start]"
      exit 0
      ;;
  esac
done

fail() {
  echo "ОШИБКА: $*" >&2
  exit 1
}

say() {
  echo "==> $*"
}

[ "$(id -u 2>/dev/null)" = "0" ] || fail "нужны права root (запустите через SSH от root)"

machine=$(uname -m 2>/dev/null || echo unknown)
case "$machine" in
  armv7l|armv7|armv8l) : ;;
  *) fail "неподдерживаемая архитектура: $machine (нужен ARMv7: LJ594V, webOS 3.x)" ;;
esac

[ -d /dev/net ] || fail "нет /dev/net — ядро без TUN"
[ -c /dev/net/tun ] || fail "нет /dev/net/tun — TUN недоступен в этой прошивке"

for f in sing-box lgvpnd lgvpnctl lgvpn-supervisor; do
  [ -f "$SRC/$f" ] || fail "в $SRC нет файла $f"
  [ -s "$SRC/$f" ] || fail "файл $SRC/$f пустой — сборка повреждена"
done

say "Проверка ELF"
for f in sing-box lgvpnd; do
  magic=$(head -c 4 "$SRC/$f" 2>/dev/null | od -An -tx1 2>/dev/null | tr -d ' \n')
  if [ -n "$magic" ] && [ "$magic" != "7f454c46" ]; then
    fail "$f не является ELF-файлом (magic $magic)"
  fi
done

say "Остановка предыдущей версии"
if [ -x "$BASE/bin/lgvpnd" ]; then
  "$BASE/bin/lgvpnd" -stop >/dev/null 2>&1 || true
fi

say "Каталоги в $BASE"
mkdir -p "$BASE/bin" "$BASE/logs" "$BASE/runtime" "$BASE/backup" || fail "не удалось создать $BASE"
chmod 700 "$BASE" "$BASE/logs" "$BASE/runtime" "$BASE/backup" "$BASE/bin" 2>/dev/null || true

say "Копирование файлов"
for f in sing-box lgvpnd; do
  cp -f "$SRC/$f" "$BASE/bin/$f.new" || fail "не удалось скопировать $f"
  chmod 755 "$BASE/bin/$f.new"
  mv -f "$BASE/bin/$f.new" "$BASE/bin/$f" || fail "не удалось заменить $f"
done
cp -f "$SRC/lgvpnctl" "$BASE/bin/lgvpnctl.new" || fail "не удалось скопировать lgvpnctl"
chmod 755 "$BASE/bin/lgvpnctl.new"
mv -f "$BASE/bin/lgvpnctl.new" "$BASE/bin/lgvpnctl"
cp -f "$SRC/lgvpn-supervisor" "$BASE/bin/lgvpn-supervisor.new" || fail "не удалось скопировать супервизор"
chmod 755 "$BASE/bin/lgvpn-supervisor.new"
mv -f "$BASE/bin/lgvpn-supervisor.new" "$BASE/bin/lgvpn-supervisor"

say "Проверка запуска бинарников"
"$BASE/bin/lgvpnd" -version >/dev/null 2>&1 || fail "lgvpnd не запускается на этом телевизоре"
"$BASE/bin/sing-box" version >/dev/null 2>&1 || fail "sing-box не запускается на этом телевизоре"

if [ -d "$INITD" ]; then
  if [ -f "$SELF_DIR/init.d-lgvpn" ]; then
    say "Установка автозапуска: $INITD/lgvpn"
    cp -f "$SELF_DIR/init.d-lgvpn" "$INITD/lgvpn" || fail "не удалось установить автозапуск"
    chmod 755 "$INITD/lgvpn" 2>/dev/null || true
    if [ ! -x "$INITD/lgvpn" ]; then
      fail "хук автозапуска $INITD/lgvpn не исполняемый"
    fi
    if [ -f /var/lib/webosbrew/startup.sh ]; then
      echo "    Цепочка автозапуска: /var/lib/webosbrew/startup.sh → init.d/lgvpn"
    else
      echo "ВНИМАНИЕ: /var/lib/webosbrew/startup.sh не найден — автозапуск может не сработать." >&2
      echo "          Установите Homebrew Channel и перезагрузите телевизор." >&2
    fi
    if [ -f /mnt/lg/cmn_data/wam/extra_conf.sh ]; then
      echo "    WAM-хук начальной загрузки: /mnt/lg/cmn_data/wam/extra_conf.sh"
    fi
  else
    echo "ВНИМАНИЕ: рядом с install.sh нет init.d-lgvpn — автозапуск не установлен." >&2
  fi
else
  echo "ВНИМАНИЕ: $INITD не найден. Автозапуск при включении телевизора не настроен." >&2
  echo "          Установите Homebrew Channel и повторите установку." >&2
fi

if [ "$START" = "1" ]; then
  say "Запуск службы"
  "$BASE/bin/lgvpnctl" start || true

  i=0
  ok=0
  while [ "$i" -lt 20 ]; do
    if "$BASE/bin/lgvpnd" -status 2>/dev/null | grep -q '"running": *true'; then
      ok=1
      break
    fi
    sleep 1
    i=$((i + 1))
  done
  if [ "$ok" = "1" ]; then
    say "Служба отвечает по адресу 127.0.0.1:8787"
  else
    echo "ВНИМАНИЕ: служба не ответила за 20 секунд." >&2
    echo "          Посмотрите: $BASE/bin/lgvpnctl logs 40" >&2
  fi
fi

say "Готово"
echo "Служба:    $BASE"
echo "Движок:    $BASE/bin/sing-box"
echo "Управление: $BASE/bin/lgvpnctl {start|stop|restart|status|doctor|rollback|logs}"
echo "Приложение: установите LG-VPN.ipk через Homebrew Channel, если ещё не установлено."
