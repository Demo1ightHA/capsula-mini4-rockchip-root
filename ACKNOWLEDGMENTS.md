# Источники и благодарности

Это самостоятельное руководство для Capsula-mini-4, основанное на работе
сообщества. Мы не являемся авторами перечисленных ниже сторонних проектов.

| Источник и авторы | Что использовано | Лицензия проверенной версии |
|---|---|---|
| [LibreCapsula](https://librecapsula.org/), Roman Shishkin и участники сообщества | Документация по устройству и userspace-доступу через userdata | В скачанном репозитории вики отдельная лицензия не обнаружена; здесь дана ссылка, текст вики не распространяется |
| [capsula-jb v0.1.5](https://github.com/librecapsula/capsula-jb/tree/v0.1.5), Roman Shishkin и LibreCapsula contributors | Исходная хостовая утилита, backup и протокол Rockchip; наш скрипт подготавливает отдельную копию EXE с Mini-4 BOOT | [MIT](https://github.com/librecapsula/capsula-jb/blob/v0.1.5/LICENSE), Copyright (c) 2026 LibreCapsula contributors |
| [capsulad](https://github.com/m4l3vich/capsulad/tree/620877cea6017cb0bfe9e105eea5c6de29526d1c), Evgeny Malevich / m4l3vich и участники проекта | Работа со штатной периферией и подход к init-диспетчеру в нашем проекте | В этом коммите общая лицензия проекта не обнаружена; лицензии отдельных зависимостей не заменяют её. Код и бинарники capsulad здесь не включены |
| [BigfootACA/adbd](https://github.com/BigfootACA/adbd/tree/a1b91d7eb8eac41a799308ea1194cf042d0d34c6), BigfootACA и авторы AOSP / android-tools | Исходная база USB FunctionFS adbd для локальной сборки | [Apache-2.0 — LICENSE](https://github.com/BigfootACA/adbd/blob/a1b91d7eb8eac41a799308ea1194cf042d0d34c6/LICENSE) и отдельный [BSD-текст — COPYING](https://github.com/BigfootACA/adbd/blob/a1b91d7eb8eac41a799308ea1194cf042d0d34c6/COPYING) |
| [AOSP system/core](https://android.googlesource.com/platform/system/core/+/4f247d753a8865cd16292ff0b720b72c28049786/libmincrypt/), The Android Open Source Project | libmincrypt для проверки подписи ADB в локальной сборке | BSD с тремя условиями в NOTICE и заголовках исходников; rsa.c — Copyright 2012, sha.c / NOTICE — Copyright 2008 |

## Что распространяет этот репозиторий

Наша инструкция, Python-утилита, тесты, настройки CI и фото переходника
публикуются под [MIT](LICENSE). Она относится к нашим материалам и не
перелицензирует сторонние компоненты.

Исходники и бинарники перечисленных проектов, драйверы, заводские образы,
BOOT и персональные userdata в репозиторий не включены. Входные файлы
пользователь получает самостоятельно. Контрольные суммы относятся к
общедоступным артефактам, а не к индивидуальным данным колонки.

Полные проверенные тексты сторонних уведомлений сохранены в
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Это справочная копия,
а не лицензия на наш репозиторий целиком. При распространении подготовленного
EXE нужно сохранить MIT-уведомление capsula-jb и отдельно проверить права
на встроенный заводской BOOT. При публикации adbd нужны уведомления его
исходников и зависимостей, отметки о внесённых изменениях и исходные лицензии.
Публичная сборка adbd и образ userdata пока не поставляются.

Заводская прошивка, библиотеки, звуки и BOOT принадлежат соответствующим
правообладателям. Их наличие в заводской системе не означает разрешения
перераспространять их под MIT.
