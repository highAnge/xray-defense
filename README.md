# xray-defense

Скрипт защиты Linux-сервера и Xray-ноды с единым белым списком.

## Установка

```bash
sudo curl -fsSL "[https://raw.githubusercontent.com/highAnge/xray-defense/main/xray-defense.sh](https://raw.githubusercontent.com/highAnge/xray-defense/main/xray-defense.sh)" -o /tmp/xray-defense.sh.new \
  && sudo bash -n /tmp/xray-defense.sh.new \
  && sudo bash /tmp/xray-defense.sh.new
```

При первом запуске скрипт сам установится в /opt/xray-defense/xray-defense.sh, создаст команду /usr/local/bin/xray-defense и предложит удалить /tmp/xray-defense.sh.new.

## Запуск

```bash
xray-defense
```

## Обновление
Через пункт 11) Обновить скрипт в главном меню (при каждом запуске версия проверяется автоматически) или вручную — настройки и белый список в /opt/xray-defense/ сохраняются:

```bash
sudo curl -fsSL "[https://raw.githubusercontent.com/highAnge/xray-defense/main/xray-defense.sh](https://raw.githubusercontent.com/highAnge/xray-defense/main/xray-defense.sh)" -o /tmp/xray-defense.sh.new \
  && sudo bash -n /tmp/xray-defense.sh.new \
  && sudo install -D -m 700 -o root -g root /tmp/xray-defense.sh.new /opt/xray-defense/xray-defense.sh \
  && sudo rm -f /tmp/xray-defense.sh.new
```
