# bin-lens

> Zero-dependency ELF, PE/COFF, and Mach-O binary forensic, hardening, and cross-build diff auditor.  
> 零外部依赖的跨平台二进制安全加固评估、取证分析与跨版本构建回归对比工具（支持 ELF / PE / Mach-O / Universal Fat）。

---

## 1. 项目动机与概述 (Motivation & Overview)

在现代软件供应链与安全工程中，编译产物（Linux ELF、Windows PE/EXE/DLL、macOS Mach-O / Universal Fat）往往在发布前缺乏自动化的二进制层面验证：
- 编译标志回归（例如误删 `-fPIE -pie`、`-Wl,-z,relro,-z,now`、`/guard:cf` 或 `/DYNAMICBASE`）；
- 动态链接器劫持面（不安全的相对路径 / `/tmp` 路径 `RPATH`、`RUNPATH`）；
- 违反 W^X 的 `RWX`（同时可写且可执行）节或段；
- 取证异常信号（高熵加壳节区 `UPX0`/`.vmp0`、PE TLS 回调函数、被篡改的 Rich Header 校验和、PDB 本地用户名路径泄露）；
- 跨版本发布的依赖库膨胀、导出符号破坏性变更与加固状态回退。

`bin-lens` **完全基于 Python 标准库**（仅使用 `struct`、`hashlib`、`math`、`json`、`re` 等标准模块），无需安装 `pyelftools`、`pefile`、`lief` 或系统原生 `readelf`/`objdump`/`otool`，即可在 Linux、Windows、macOS 离线环境中对任意架构二进制文件执行结构解析、安全加固评分（0–100 / Grade A–F）、取证规则审计、版本 Diff 与 CI 门禁输出。

---

## 2. 核心功能 (Key Features)

- **三平台原生二进制零依赖解析 (`parsers/`)**
  - **ELF32 / ELF64 (Little & Big Endian)**：解析 Program Headers (`PT_LOAD`, `PT_DYNAMIC`, `PT_INTERP`, `PT_GNU_STACK`, `PT_GNU_RELRO`, `PT_NOTE`)、Section Headers、`.dynsym`/`.symtab` 符号表、`DT_NEEDED`/`DT_RPATH`/`DT_RUNPATH`/`DT_BIND_NOW`/`DF_1_PIE`，以及 `NT_GNU_BUILD_ID` 与 `NT_GNU_PROPERTY_TYPE_0`（x86-64 Intel CET `IBT`/`SHSTK` 与 AArch64 `BTI`/`PAC`）。
  - **PE32 / PE32+ (`.exe` / `.dll` / `.sys`)**：解析 DOS/COFF/Optional Header、`DllCharacteristics`、**PE Rich Header XOR 解密与校验和验证**、导出表/导入表/延迟加载导入表、Authenticode 安全目录、Base Relocation 校验、CodeView `RSDS` PDB 路径提取与 TLS Callbacks 探测。
  - **Mach-O 32/64 & Universal Fat (`0xCAFEBABE`)**：区分 Java `.class` 与 Fat Mach-O，逐架构切片（Slice）解析 `LC_SEGMENT_64`、`LC_LOAD_DYLIB`、`LC_RPATH`、`LC_SYMTAB`、`LC_CODE_SIGNATURE`、`LC_UUID`、`LC_ENCRYPTION_INFO` 与 `LC_BUILD_VERSION`。
- **统一安全加固评分卡与取证规则引擎 (`analyzer.py`)**
  - 统一评估 NX/DEP、PIE/ASLR（含 64-bit `HIGH_ENTROPY_VA`）、RELRO（Full/Partial/None）、Stack Canary（`__stack_chk_fail` / `/GS`）、`FORTIFY_SOURCE` (`*_chk`)、硬件/软件 CFI（CET / BTI / PAC / Guard CFG）与代码签名。
  - 检出 `RWX` 节/段（`BIN-MEM-001`）、`RPATH`/`RUNPATH` 劫持（`BIN-RPATH-001`）、高危 C API（`gets`/`strcpy`/`system` 等）、进程注入组合 API、高熵/加壳节区（香农熵与卡方均匀度）、PE TLS 回调、Rich Header 校验和篡改与本地 PDB 路径泄露。
- **跨构建版本 Diff 与回归门禁 (`differ.py`)**
  - 对比新旧构建产物的加固项退化（如 `ENABLED -> DISABLED`）、新增/移除依赖库、导入导出符号变化、节区体积与熵值波动，支持 `--fail-on-regression`。
- **多格式报告与 CI 集成 (`reporters.py`)**
  - 支持终端表格 (`text`)、结构化 `json`、GitHub Code Scanning 兼容的 **SARIF 2.1.0** (`sarif`) 以及**完全离线的交互式 HTML 报告** (`html`，内置严重度过滤与节区体积/熵值可视化条形图)。

---

## 3. 目录与架构设计 (Project Structure)

```text
bin-lens/
├── environment.yml              # Conda 环境配置 (Python >= 3.10 + pytest)
├── pyproject.toml               # 包构建与 CLI 入口配置
├── LICENSE                      # MIT License
├── README.md
├── src/
│   └── bin_lens/
│       ├── __init__.py
│       ├── __main__.py          # python -m bin_lens 入口
│       ├── cli.py               # CLI 子命令 (inspect, audit, diff, scan, strings)
│       ├── models.py            # 统一二进制信息、评分卡、告警与 Diff 数据模型
│       ├── utils.py             # 香农熵、卡方检验、安全解包与 IOC 字符串提取
│       ├── analyzer.py          # 加固评分卡与安全/取证规则引擎
│       ├── differ.py            # 跨构建二进制 Diff 与回归检测引擎
│       ├── reporters.py         # Text / JSON / SARIF 2.1.0 / 离线 HTML 报告生成器
│       └── parsers/
│           ├── __init__.py      # 格式探测与统一调度
│           ├── elf.py           # ELF32/ELF64 (LE/BE) 解析器
│           ├── pe.py            # PE32/PE32+ (含 Rich Header/TLS/PDB) 解析器
│           └── macho.py         # Mach-O 32/64 & Universal Fat 解析器
└── tests/
    ├── builders.py              # 纯 Python 构造真实规范 ELF/PE/Mach-O 测试样本
    ├── test_parsers.py
    ├── test_analyzer.py
    ├── test_differ.py
    ├── test_reporters.py
    └── test_cli.py
```

---

## 4. 安装与快速开始 (Installation & Quick Start)

### 使用 Conda（推荐）

```bash
# 创建并激活 Conda 环境
conda env create -f environment.yml
conda activate bin-lens

# 以可编辑模式安装（零第三方运行时依赖）
pip install -e . --no-build-isolation
```

也可以直接使用系统或 Conda 中的 Python（>= 3.10）：

```bash
# Windows (指定 Conda Python)
I:\Anaconda\python.exe -m pip install -e . --no-build-isolation
```

### 运行 CLI

```bash
# 查看帮助
bin-lens --help
# 或直接通过模块运行
python -m bin_lens --help
```

---

## 5. 使用示例 (Usage Examples)

### 1) 深度检查单个二进制并导出交互式 HTML 报告
```bash
bin-lens inspect ./build/app.elf
bin-lens inspect C:\Windows\System32\notepad.exe --format html -o notepad_report.html
```

### 2) CI/CD 安全门禁审计（发现 High 以上告警或评分低于 80 时返回非零退出码）
```bash
bin-lens audit ./dist/service --fail-on high --min-score 80
```

### 3) 跨版本构建对比与加固回归检查
```bash
bin-lens diff ./releases/v1.0/app.elf ./releases/v1.1/app.elf --fail-on-regression
bin-lens diff ./v1.dll ./v2.dll --format json -o diff.json
```

### 4) 递归扫描产物目录并导出 SARIF 2.1.0
```bash
bin-lens scan ./dist/ --format sarif -o bin-lens.sarif
```

### 5) 提取 ASCII / UTF-16LE 字符串并仅过滤高价值 IOC（URL / IP / 敏感路径 / 命令）
```bash
bin-lens strings ./suspect.exe --ioc-only --min-len 6
```

---

## 6. 测试验证 (Testing)

测试套件在 `tests/builders.py` 中使用纯 Python 字节级构造合规的 ELF64（LE/BE、CET/BTI/PAC）、PE32+（含 Rich Header 校验和、导入导出表、CodeView PDB、TLS Callbacks）及 Mach-O / Universal Fat 样本，无需依赖外部样本或网络即可完整验证所有解析、评分、Diff、SARIF/HTML 报告与 CLI 路径：

```bash
# 标准 Python / Conda 环境
pytest -v

# 或在 Windows Conda 环境直接运行
I:\Anaconda\python.exe -m pytest -v
```

---

## 7. 许可证 (License)

本项目基于 [MIT License](LICENSE) 开源（Copyright © 2026 Andyt2666）。
