# dlunpack

<p align="center">
  <img src="assets/AppIcon.png" width="110" alt="dlunpack app icon">
</p>

**把“下载完之后还要改名、输密码、逐层解压”变成一个动作：选文件。**

`dlunpack` 会自动识别文件真实格式，逐层处理包装压缩包、分卷、伪装文件和改名文件，自动尝试并记住密码；最终把主程序放回压缩包所在的目录。GUI 和命令行共用同一套内核，所有处理都在本机完成。

> 关键词：深层嵌套 · 伪装包/图种 · 分卷 · 密码自动记忆 · 主程序归位 · macOS 图形界面 + 命令行

## 它替你省掉的操作

很多下载不是简单的 `.zip`，而是这样的链：

```text
下载文件.mp4.bz2
  → 解出伪装文件.MOV
  → 里面其实是加密 ZIP
  → 解出 .001删除中文 / .002 分卷
  → 7z 解出游戏/程序目录
```

手动处理通常要反复改名、尝试解压器、逐层输入密码。`dlunpack` 的流程是：

```text
添加文件/文件夹
  → 自动开始
  → 按内容识别当前容器
  → 递归处理包装层
  → 自动尝试密码
  → 删除中间层
  → 把主要程序放回压缩包所在目录
```

## 核心能力

- **自动识别格式**：ZIP、7z、RAR/RAR5、RAR SFX、bzip2、LZ4；不依赖文件扩展名。
- **处理伪装和嵌套**：视频/图片后追加 ZIP、图片内嵌 RAR/7z（图种）、伪装成 `.MOV` 的加密 ZIP、深层 7z/RAR 包装链。
- **分卷聚合**：`7z.001/.002`、RAR 分卷、ZIP 分卷；支持跨目录的 7z/ZIP 分卷，同时兼容 WinRAR 式改名，例如第一分卷叫 `.001删除中文`、后续是 `.002`。
- **只沿包装层递归**：如果已经解到游戏/程序目录，就停止继续拆；内部的 `Tool/update_7z`、更新包等会保持原样。
- **密码自动化**：支持命令行密码、密码文件、历史密码、同目录密码提示文件、交互输入；只保存真正成功过的密码。加密 ZIP 会按 UTF-8、GBK/GB18030、Big5、CP437 等常见密码编码依次尝试，兼容老式中文 ZIP 的密码编码。
- **主程序归位**：主 APK 文件直接放到压缩包所在目录；主 EXE 所在的整个文件夹搬到压缩包所在目录。
- **安全默认**：不修改原始下载文件；目标位置已有同名文件/目录时跳过；临时工作目录自动清理。
- **图形界面**：添加后自动开始，运行中可继续添加；队列、当前文件、层数、总进度、日志、失败重试、密码管理、目录记忆、逐文件夹 zip 压缩。
- **命令行**：适合批处理或无人值守场景。
- **真实世界容错**：`unrar` 遇到非密码失败（如异常文件名编码导致 `Illegal byte sequence`）时，会自动用 7-Zip 重试；ZIP 使用了 Python 不支持的压缩方式时也会自动回退 7-Zip。

## 快速开始

### 环境

- macOS 11 或更高版本。
- 当前发布版本为 **Apple Silicon（arm64）**；仓库内附带的 `7zz`、`unrar`、`rar` 也是 arm64。
- 需要本机有 Python 3（建议 3.9+）并带 `tkinter`。可以用下面的命令检查：

```sh
python3 -c 'import tkinter; print("tkinter ok")'
```

不需要安装任何第三方 Python 包。

### 图形界面

从 [Releases](https://github.com/wenhe-cpu/dlunpack/releases) 下载打包好的 zip，或直接使用仓库里的 `dlunpack.app`，双击打开。

也可以在项目目录里启动：

```sh
open dlunpack.app
```

由于当前构建只做了本机 ad-hoc 签名、尚未 Apple 公证，首次打开若被 Gatekeeper 拦截：

1. 右键 `dlunpack.app`，选择“打开”；
2. 或执行：

```sh
xattr -dr com.apple.quarantine dlunpack.app
```

启动日志在 `~/Library/Logs/dlunpack-gui.log`。

### 命令行

```sh
git clone https://github.com/wenhe-cpu/dlunpack.git
cd dlunpack

# 处理单个压缩包
./bin/dlunpack "/path/to/download/package"

# 直接提供密码
./bin/dlunpack "/path/to/download/package" -p "password"

# 同时尝试多个密码
./bin/dlunpack "/path/to/download/package" -p "password-A" -p "password-B"

# 每行一个密码的文件
chmod 600 /path/to/passwords.txt
./bin/dlunpack "/path/to/download/package" --password-file /path/to/passwords.txt

# 无人值守：没有可用密码就直接失败，不等待输入
./bin/dlunpack --no-prompts "/path/to/download/package"

# 把结果输出到指定目录；默认是压缩包所在目录
./bin/dlunpack -o /tmp/extract-test "/path/to/download/package"
```

目录也可以作为参数：

- 默认只扫描目录当前层的压缩包。
- 加 `--recursive` 会递归扫描子目录；不建议对已经整理好的成品游戏目录随意使用。
- 传入多个路径时会按文件/分卷组去重。

默认结果放在压缩包所在目录；正式使用建议不加 `-o`。

## 密码处理

密码候选按以下顺序参与尝试：

1. 同目录的密码提示文件；
2. `-p` 和 `--password-file` 提供的密码；
3. 本地历史成功密码；
4. 命令行交互提示（未加 `--no-prompts` 时）。

密码成功一次后会自动保存，后续遇到同一密码直接复用。

### 历史密码

- 保存位置：`~/Library/Application Support/dlunpack/passwords.json`
- 文件权限自动设为 `600`
- 只保存真正成功打开某一层的密码；错误密码不会记录
- 可通过 `--password-store PATH` 或环境变量 `DLUNPACK_PASSWORD_STORE` 指定其他位置
- 可用 `--no-password-store` 让本次运行完全不读不写密码记录
- GUI 顶部“密码记录 (N)”可管理密码：添加、编辑、按住 `Command`/`Shift` 多选删除

目前密码以本机明文 JSON 保存，尚未接入 macOS 钥匙串。如果不想保存，可使用 `--no-password-store` 或删除该文件。

### 同目录密码提示文件

如果压缩包旁边有空文件或其他文件名形如：

```text
解压密码  my-password
解压密码: my-password
解压密码：my-password
```

会从中提取密码作为优先候选。密码值不会写入日志；成功后同样存入密码记录。

这个机制适合“下载站把密码直接写在文件名里”的常见包。

## 主程序归位

解压结束后的最终放置规则：

- **APK**：在最终结果中取所在目录层级最浅的 `.apk`；同一层有多个时取文件体积最大的那个，只把这个 APK 文件移动到压缩包所在目录。
- **分片 APK**：如果主 APK 使用 `xxx-0001-of-0002.apk` 这种编号分片，会把同一组的所有分片一起移动到压缩包所在目录。
- **EXE**：取包含 `.exe` 的文件夹中层级最浅的一个；同一层有多个文件夹时，取文件夹内容总体积最大的那个，把这个文件夹整体移动到压缩包所在目录。
- 同时存在 APK 和 PC/EXE 版本时，两者都会处理。
- 其他文件和目录保持原结构；移动后变空的上级包装目录会清理。
- 目标位置已有同名文件/目录时跳过并记录日志，不覆盖。
- 游戏/程序目录内部的更新包或压缩包保持原样，不会自动拆开。

例如一个包含 Android APK 和 PC 版本的下载，解压后会把 APK 文件直接放在源目录，同时把包含 `Game.exe` 的整个 `PC/` 文件夹搬到源目录。

## 已覆盖的格式与分支

| 分支 | 处理方式 |
| --- | --- |
| 普通 ZIP | Python `zipfile` 安全解压 |
| ZIP 前/后缀带有视频等额外字节 | 按 ZIP 中央目录定位，裁出 ZIP 段后解压 |
| 加密 ZIP（ZipCrypto/AES） | 用 7-Zip 尝试密码 |
| ZIP 使用 Python 不支持的压缩方式（如 PPMd/Deflate64） | 自动改用 7-Zip；带图片/视频前缀时先按 ZIP 目录裁出再解 |
| 带前缀的 AES 加密 ZIP（如伪装成 MOV 的包） | 按 ZIP 中央目录裁出后再由 7-Zip 解密 |
| 图片前/后缀里藏着 RAR/7z（图种） | 扫描包装文件开头，识别内嵌 RAR/7z 后交给对应工具；原图片保持不变 |
| 普通 7z、加密头 7z、只加密数据 7z | 用 7-Zip；先试空密码，再试密码列表/交互询问 |
| 7z 分卷 | 按卷号聚合后交给 7-Zip |
| 第一分卷带 `.001删除中文` 后缀的 7z 分卷 | 和后续卷一起聚合；临时用标准卷名硬链接后交给 7-Zip |
| 7z/ZIP 分卷跨目录（如 `.001` 在子目录、`.002` 在上层） | 按卷名跨目录合并，并在临时目录生成标准卷名后由 7-Zip 解压 |
| RAR / RAR SFX | RARLAB 官方 `unrar`，支持数据加密和加密头 |
| RAR 非密码失败（如 `Illegal byte sequence`） | 自动改用 7-Zip 重试一次；密码错误仍继续尝试密码候选 |
| bzip2 单文件（如 `*.MOV.bz2`） | 用 Python `bz2` 解出内部文件，再递归探测下一层 |
| LZ4 单文件（如 `*.rar.lz4`） | 调用内置 macOS `lz4` 解出原始文件，再递归探测下一层 |
| 嵌套包装层 | 递归解压；同名的包装目录会合并，避免无意义的重复层级 |
| 包装层带少量说明/图片文件 | 继续解压内部容器，并保留说明文件 |
| 游戏/程序目录内部的压缩包（如 `Tool/update_7z`） | 当作内部资源保持原样，不递归、不误索密码 |
| APK/IPA/JAR/DOCX 等成品包 | 当成最终产物，不会误拆 |
| 多个已知密码、逐层尝试 | 支持重复 `-p`、密码文件、历史密码、提示文件、交互输入 |

## 局限与后续

- bzip2 和 LZ4 单文件外层已支持；gzip / xz / tar 等还没有自动路由。
- RAR 等其他分卷的跨目录聚合尚未覆盖；7z/ZIP 已支持。
- 图片内嵌 RAR/7z 的签名扫描范围是包装文件开头 8MB；如果压缩包追加在更后面，需要扩大扫描范围或按媒体结束位置解析。
- 视频后追加的加密 ZIP 会先把 ZIP 段复制到临时目录再交给 7-Zip 试密码；大文件会临时多占一份 ZIP 大小的空间。
- GUI 总进度按队列项数计算，压缩进度按文件夹数量计算；目前没有解析 7-Zip/unrar 的字节级进度。
- 还没有监听下载目录自动开始，也没有 Finder 拖放到应用图标/窗口。
- 应用尚未 Apple 公证，且依赖本机 Python 3 + tkinter。
- 压缩功能当前仅支持把整个文件夹压成普通无密码 zip；还没有单文件压缩、加密压缩、分卷压缩或压缩级别设置。
- 密码尚未接入 macOS 钥匙串；当前为权限 `600` 的本地 JSON。
- 现阶段仅对 macOS/Apple Silicon 的随附工具做了完整验证。

## 项目结构

```text
dlunpack/
  dlunpack.app            已构建的 macOS 应用（Apple Silicon）
  bin/dlunpack            命令行入口
  bin/dlunpack-gui        图形界面启动脚本
  dlunpack/gui.py         Tkinter 图形界面
  dlunpack/detect.py      探测容器、分卷组、包装层
  dlunpack/extractors.py  bzip2 / LZ4 / 7z / RAR / ZIP 解压和密码重试
  dlunpack/compress.py    逐文件夹生成无密码 zip
  dlunpack/pipeline.py    递归处理、目录合并、最终放置
  dlunpack/passwords.py   密码候选、提示文件和本地密码记忆
  dlunpack/settings.py    目录记忆等本地 GUI 设置
  dlunpack/cli.py         命令行参数和交互提示
  assets/                 应用图标
  scripts/build_app.sh    重新构建 macOS 应用
  tests/                  自动化测试
  vendor/                 RARLAB 官方 macOS 工具、7-Zip 和 LZ4
```

## 测试

```sh
cd dlunpack
python3 -m unittest discover -s tests -v
```

当前有 **46 个测试**全部通过，覆盖：

- MP4 前缀 ZIP、MP4 内嵌加密 ZIP → 内层 7z
- JPEG/图片内嵌 RAR（图种）
- 加密头 7z、数据加密 7z、加密 RAR 头、RAR SFX
- RAR 非密码失败自动回退 7-Zip
- 分卷 7z、第一分卷带 `删除中文` 后缀的 7z 分卷、跨目录 7z 分卷
- 加密 ZIP、带前缀的 AES 加密 ZIP、ZIP 不支持的压缩方式（PPMd）回退、bzip2 → 加密 ZIP、LZ4 → 加密 RAR
- 同目录密码提示文件解析
- 嵌套加密包装层、带说明文件时继续解压
- 游戏目录内部压缩包不误拆
- 主 APK 文件、编号分片 APK 组和主 EXE 文件夹归位
- APK 不误拆、密码保存与自动复用、已有结果不覆盖
- GUI 队列、添加即自动解压、运行中继续添加、密码管理、多选删除、目录记忆
- 逐文件夹 zip 压缩、跳过已有 zip、覆盖重压

测试使用合成样本，不会启动解压出来的游戏或 APK；测试依赖仓库内附带的 macOS 工具。

## 隐私与安全

- 本工具只处理本地文件，不下载资源，也不发起网络请求（密码提示和设置都保存在本机）。
- 密码值不会写入运行日志或调试输出。
- 原始压缩包不会被修改。
- 解压出来的程序不会自动运行；请自行确认文件来源和安全性。
- 处理来源不明的压缩包时，建议先使用 `--no-password-store`，或在 GUI 密码管理窗口中控制本地密码记录。

## 第三方工具与许可

仓库内 `vendor/` 附带 macOS ARM64 工具：

- RARLAB 命令行包 7.30：`rar` + `unrar`，解压使用 `unrar`；
- 7-Zip 官方命令行 26.06：`7zz`；
- LZ4 1.10.0：`lz4` 命令行（含上游源码包）；命令行部分为 GPL-2.0-or-later，LZ4 库部分为 BSD-2-Clause。

相关授权文件随工具包保留在各自目录中。RARLAB 的 RAR 为 Trial 版本；如果长期或商业使用，请遵循 RARLAB 的许可条款。项目代码本身以 MIT 许可发布，详见 [LICENSE](LICENSE)。

## License

[MIT](LICENSE) © 2026 wenhe-cpu
