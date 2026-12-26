<div align="center">

# OnePlus FinaSU SUSFS

**Автоматическая сборка ядер OnePlus | KernelSU / KernelSU-Next / SukiSU-Nova / BakaSU / FinaSU + SUSFS + VPNHide Built-in**

[![Release](https://img.shields.io/github/v/release/RYM-REQUIEM/OnePlus_FinaSU_SUSFS?label=Release&style=flat-square&logo=github&logoColor=white&color=2ea44f)](https://github.com/RYM-REQUIEM/OnePlus_FinaSU_SUSFS/releases)
[![SukiSU-Nova](https://img.shields.io/badge/SukiSU--Nova-Supported-5AA300?style=flat-square)](https://git.nya.shirkneko.top:20003/shirkneko/SukiSU)
[![BakaSU](https://img.shields.io/badge/BakaSU-Supported-5AA300?style=flat-square)](https://github.com/Baka-SU/BakaSU)
[![FinaSU](https://img.shields.io/badge/FinaSU-Supported-5AA300?style=flat-square)](https://github.com/LyraVoid/FinaSU)
[![SUSFS](https://img.shields.io/badge/SUSFS-Integrated-E67E22?style=flat-square)](https://gitlab.com/simonpunk/susfs4ksu)
[![VPNHide](https://img.shields.io/badge/VPNHide-Built--in-3B82F6?style=flat-square)](https://github.com/okhsunrog/vpnhide)

**Русский** | [English](#english)

</div>

## 📖 Описание

Репозиторий автоматически собирает кастомные GKI-ядра для смартфонов **OnePlus (Oppo / Realme)** через GitHub Actions с интеграцией **FinaSU / KernelSU / KernelSU-Next / SukiSU-Nova / BakaSU**, встроенного **SUSFS** (без LKM), встроенного драйвера **VPNHide (`CONFIG_VPNHIDE=y`)**, защиты разделов **BBG** и сетевых/системных патчей.

- Форк и развитие рабочих процессов: [WildKernels/OnePlus_KernelSU_SUSFS](https://github.com/WildKernels/OnePlus_KernelSU_SUSFS) и [LingLuo17/OnePlus_KernelSU_SUSFS](https://github.com/LingLuo17/OnePlus_KernelSU_SUSFS)
- Поддерживаемые ветки: **ColorOS 15 / ColorOS 16 / ColorOS 17 (Android 15 / 16 / 17)**, GKI `5.10 / 5.15 / 6.1 / 6.6 / 6.12 / 6.18`
- Правило совместимости: ***ядро подходит для прошивки, если совпадает версия ядра и KMI (например, `6.1.157-android14-11` на OnePlus 13R / Ace 5).***
- Все ядра собираются на базе [OnePlusOSS](https://github.com/OnePlusOSS) и предназначены для стоковых прошивок.

## 📦 Рабочие процессы (Workflows)

| Workflow | Назначение | Примечание |
|:---|:---|:---|
| `oneplus-custom.yml` | Сборка под конкретное устройство | Выбор модели (`ColorOS 15 / 16 / 17`), KSU, VPNHide, LTO, кастомная версия и дата |
| `build-kernel-release.yml` | Пакетная сборка и публикация Release | Фильтр по `ColorOS15+16+17` / `ColorOS15+16` / `ColorOS15` / `ColorOS16` / `ColorOS17` или GKI |

## ✨ Возможности

| Функция | Описание |
|:---|:---|
| 🔐 Варианты KernelSU | FinaSU / KernelSU / KernelSU-Next / SukiSU-Nova / BakaSU (in-tree GKI, без LKM-костылей) |
| 🔀 Канал менеджера | `Release (Стабильный)` или `HEAD (Последний)` с точным выравниванием версии ядра и APK |
| 🙈 SUSFS (Built-in) | Встроенное сокрытие на уровне ядра (`CONFIG_KSU_SUSFS=y`, inline hooks, без `susfs_guard_lkm`) |
| 🛡️ VPNHide (Built-in) | Встроенный in-tree драйвер `CONFIG_VPNHIDE=y` + `CONFIG_VPNHIDE_FS_HIDING=y` (`/proc/vpnhide_ctl`, без kprobes и `.ko`) |
| 🌐 Сеть (BBRv3 + FQ) | BBRv3 + FQ по умолчанию (при включении сетевых улучшений), CAKE/PIE, IPSet + IPv6 NAT, TTL/HL |
| 🛡️ BBG (Baseband Guard) | LSM-защита критических разделов от перезаписи |
| 🔔 Re-Kernel | Опциональная интеграция драйвера Re-Kernel |
| 🧷 NoMount | Опциональная интеграция VFS-метамодуля NoMount (включён по умолчанию) |
| 🛠️ HMBIRD SCX | Расширения планировщика для SM8750 / MT6991 |
| ✅ LTO & Оптимизации | ThinLTO / Full LTO (переопределяется в workflow), `-O2` / `-O3`, MLGO, патчи памяти/I/O/F2FS |
| ⚡ TMPFS XATTR / POSIX ACL | Расширенная поддержка TMPFS для метамодулей |
| </> Unicode Bypass Fix | Защита от обхода путей через непечатные символы Unicode |
| 🐳 Droidspaces & NTSync | Поддержка контейнеров и NTSync |
| 🔌 Быстрая SDP-зарядка | 900 мА вместо 500 мА для USB SDP-портов (USB 3.0) |
| ♆ USB-ADB Gating | Управление состоянием ADB по подключению USB |

## 🚀 Быстрый старт

1. Перейдите во вкладку **Actions** → выберите `OnePlus Custom Kernel Build` (или `Build and Release OnePlus Kernels`).
2. Нажмите **Run workflow** и выберите устройство (например, `OnePlus-13R-6.1.157` в списке ColorOS 16 для OnePlus 13R / Ace 5).
3. Настройте опции (`FinaSU`, `enable_vpnhide`, `enable_bbg`, `enable_network_enhancement`, `use_nomount`, `lto_mode`, `custom_version` и т.д.).
4. После сборки скачайте `*-AnyKernel3.zip` из **Artifacts** и прошейте через менеджер KernelSU / ReKernelFlasher / Recovery.

> 💡 Ссылки SUSFS автоматически берутся с [susfs4ksu](https://gitlab.com/simonpunk/susfs4ksu) (`gki-androidXX-Y.Y`) и [LingLuo17/susfs4ksu](https://github.com/LingLuo17/susfs4ksu) (`gki-android17-6.18`), либо могут быть зафиксированы в [`configs/config`](configs/config).

---

<a id="english"></a>

## 📖 English Overview

Automated **OnePlus (Oppo / Realme)** GKI kernel builds via GitHub Actions with **FinaSU / KernelSU / KernelSU-Next / SukiSU-Nova / BakaSU**, built-in **SUSFS**, built-in **VPNHide (`CONFIG_VPNHIDE=y`)**, **Baseband Guard (BBG)**, **BBRv3 + FQ default**, **NoMount**, and optimization patches across GKI `5.10 / 5.15 / 6.1 / 6.6 / 6.12 / 6.18`.

- Adapted from [WildKernels/OnePlus_KernelSU_SUSFS](https://github.com/WildKernels/OnePlus_KernelSU_SUSFS) & [LingLuo17/OnePlus_KernelSU_SUSFS](https://github.com/LingLuo17/OnePlus_KernelSU_SUSFS)
- Built from [OnePlusOSS](https://github.com/OnePlusOSS) sources for stock ColorOS / OxygenOS ROMs (matching kernel version + KMI, e.g. `6.1.157-android14` on OnePlus 13R / Ace 5).
- **VPNHide Built-in**: integrates [okhsunrog/vpnhide](https://github.com/okhsunrog/vpnhide) (`CONFIG_VPNHIDE=y`, `CONFIG_VPNHIDE_FS_HIDING=y`) directly into `vmlinux` after SUSFS patches, auto-adopted by VPN Hide Core over `/proc/vpnhide_ctl`.

## 🙏 Acknowledgments

- [WildKernels/OnePlus_KernelSU_SUSFS](https://github.com/WildKernels/OnePlus_KernelSU_SUSFS) & [WildKernels/kernel_patches](https://github.com/WildKernels/kernel_patches)
- [LingLuo17/OnePlus_KernelSU_SUSFS](https://github.com/LingLuo17/OnePlus_KernelSU_SUSFS)
- [KernelSU](https://github.com/tiann/KernelSU) / [KernelSU-Next](https://github.com/KernelSU-Next/KernelSU-Next) / [SukiSU-Nova](https://git.nya.shirkneko.top:20003/shirkneko/SukiSU) / [BakaSU](https://github.com/Baka-SU/BakaSU) / [FinaSU](https://github.com/LyraVoid/FinaSU)
- [SUSFS](https://gitlab.com/simonpunk/susfs4ksu)
- [VPNHide](https://github.com/okhsunrog/vpnhide)
- [AnyKernel3](https://github.com/osm0sis/AnyKernel3) & [ReKernelFlasher](https://github.com/Bacillusf/ReKernelFlasher)
- [Baseband Guard](https://github.com/vc-teahouse/Baseband-guard)
- [Re-Kernel](https://github.com/Sakion-Team/Re-Kernel)
- [NoMount](https://github.com/maxsteeel/nomount)
- [Droidspaces](https://github.com/ravindu644/Droidspaces-OSS)
- [OnePlusOSS](https://github.com/OnePlusOSS) & [CodeLinaro](https://git.codelinaro.org/)
