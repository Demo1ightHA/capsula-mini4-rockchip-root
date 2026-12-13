# Источники и благодарности

- [LibreCapsula](https://librecapsula.org/) и
  [руководство по jailbreak](https://librecapsula.org/firmware/jailbreak/) —
  userspace-подход через userdata.
- [capsula-jb v0.1.5](https://github.com/librecapsula/capsula-jb/releases/tag/v0.1.5),
  MIT — протокол Rockchip, backup и исходная хостовая утилита.
- [capsulad](https://github.com/m4l3vich/capsulad), исследованный коммит
  `620877cea6017cb0bfe9e105eea5c6de29526d1c` — работа со штатной
  периферией и подход к init-диспетчеру.
- [BigfootACA/adbd](https://github.com/BigfootACA/adbd), коммит
  `a1b91d7eb8eac41a799308ea1194cf042d0d34c6` — USB FunctionFS adbd.
- [AOSP system/core](https://android.googlesource.com/platform/system/core/),
  коммит `4f247d753a8865cd16292ff0b720b72c28049786` — libmincrypt
  для проверки подписи ADB.

Заводские образы и BOOT принадлежат их правообладателям.
Пользователь самостоятельно получает входные файлы по ссылкам в руководстве.
Контрольные суммы BOOT и capsula-jb относятся к общедоступным артефактам.
