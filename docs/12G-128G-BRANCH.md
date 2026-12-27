# Xiaomi Pad 6 Pro (`liuqin` / 12 GiB + 512 GiB) `hfs` 128 GiB 双系统分支参数速查

本文件记录了你这台 `e896fd08`（12 GiB RAM + 512 GiB UFS）已实机划分并经 Fastboot 校验通过的精确 GPT 参数，供在 `QPRS-6/liuqin-MacOS` 上建 `12g-128g` 分支时直接填入。

## 1. 实机精确分区布局（4096 B LBA，LUN 0 `/dev/block/sda`）
- `sda1` ~ `sda34`：100% 保持原厂不动（终点 LBA `2,758,143`）
- `sda35`（`userdata`，ColorOS 17）：
  - `first_lba = 2758144`
  - `last_lba  = 90657535`
  - `size      = 87,899,392` sectors = `360,035,909,632 B`（`335.31 GiB`）
  - Type GUID：`1B81E7E6-F50D-419B-A739-2AEEF8DA3335`（`Android user data`）
  - Unique GUID：`CD35A755-2B75-1E74-D6DD-4FE9F7C2653F`
- `sda36`（`hfs`，macOS 27.3 专用）：
  - `first_lba = 90657536`
  - `last_lba  = 124211967`
  - `size      = 33,554,432` sectors = `137,438,953,472 B`（`0x2000000000`，精确 `128.00 GiB`）
  - Type GUID：`48465300-0000-11AA-AA11-00306543ECAC`（`Apple HFS/HFS+`）
  - Fastboot 校验实测：`partition-size:hfs: 0x2000000000`、`partition-type:hfs: raw`

## 2. 新建 `liuqin-MacOS` 分支需修改的 4 处核心文件

### (1) `device/board.toml`
将 `[userdata]` 改为本机实测 LBA（保持 `kernel_args` 中的 `ufsroot=hfs` 不变）：
```toml
[userdata]
partition = "hfs"
first_lba = 90657536
last_lba  = 124211967
lba_bytes = 4096
```
同时按 `docs/12G-ADAPT.md` 修改 12 GiB 内存配置（`owned_memory_size` 等）。

### (2) `scripts/verify-hfs-mac001.py`
将 `HFS_FIRST`、`HFS_LAST` 更新为：
```python
HFS_FIRST = 90657536
HFS_LAST  = 124211967
# partition_bytes = 137438953472 (128 GiB)
```
并按 `docs/12G-ADAPT.md` 同步调整 12 GiB 内存布局断言。

### (3) `shim-tools/mkpayload_v3.py` & `scripts/build-payload-variant-mac001.sh`
按 `docs/12G-ADAPT.md` 新增 `--liuqin-12g` 变体参数（含多段 `darwinboot-memory-outside` 与高 bank `dram-size`）。

### (4) Wi-Fi 固件（已提取到同目录 `wcn6855-fw/`）
共 178 个原机固件文件（含 `amss.bin`、`amss20.bin`、`m3.bin`、`regdb.bin`、`bdwlan.elf`、`bdwlang.elf`、`Data.msc`），直接供 `scripts/native-runtime-mac001.py --wireless` 使用，**切勿提交到公开 GitHub 仓库**。

## 3. 刷入与日常切换命令（绝不碰 `userdata` 和 `boot_a`）
```sh
# 校验 hfs 分区（应返回 0x2000000000）
fastboot getvar partition-size:hfs

# 1. 刷入 macOS 根镜像到 hfs
fastboot flash hfs images/hfs-root-liuqin-mac001.simg

# 2. 首次初始化 hfs 尾部 Data overlay（仅首次）
fastboot boot images/shim-boot-liuqin-mac001-hfs-init.img

# 3. 以后每次进 macOS（临时引导；重启自动回到 ColorOS 17）
fastboot boot images/shim-boot-liuqin-mac001.img
```

## 4. 一键恢复原厂单系统方法
在第三方 Recovery 下运行同目录的 `restore-single-system-gpt.cmd`，按提示刷回 `sda_sgdisk_backup.bin` 并格式化 `userdata` 即可 100% 恢复原厂 512 GiB 单系统分区表。
