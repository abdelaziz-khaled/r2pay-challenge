# 🛡️ Android Native Reverse Engineering Toolkit — r2pay Challenge

A practical toolkit and workflow for **bypassing native protections** and **tracing execution** in the `re.pwnme` target application (OWASP MASTG UnCrackable L4 / r2pay challenge).

This repository provides scripts and debugger-driven techniques to:

- bypass anti-debug / anti-analysis protections
- intercept native library initialization
- patch native checks
- rebase and synchronize static & dynamic views
- collect and visualize syscall traces

Target architecture: **Android x86_64**

---

# 📌 Overview

Modern protected Android applications frequently rely on:

- anti-debug checks
- runtime integrity verification
- obfuscated JNI registration (via JNINativeMethod)
- native-layer defensive logic

This toolkit demonstrates a clean, repeatable workflow to regain observability and trace native execution using **GDB + Python scripting**.

---

# 📦 Repository Structure

```
.
├── libnative-lib_patched.so
├── r2pay-v1.0.apk
├── r2pay-v1.0_patched.apk
└── scripts
    ├── gdb_trace_viewer.html
    ├── libnative_patcher.py
    ├── load_library.py
    ├── syscall_trace.py
    ├── wb_data_extractor.py
    ├── wb_analyzer.py
    └── wb_viewer.html
```

---

# 🧰 Scripts Description

## Debugging & Tracing
- **load_library.py** — GDB helper to catch and control native library loading
- **syscall_trace.py** — Breakpoint-based syscall tracer
- **gdb_trace_viewer.html** — HTML viewer for syscall trace visualization

## Protection Bypassing
- **libnative_patcher.py** — Native protection patch helper

## Whitebox Cryptography Analysis
- **wb_data_extractor.py** — Extract and analyze whitebox crypto tables from memory dumps
- **wb_analyzer.py** — Perform cryptographic analysis and attack recommendation
- **wb_viewer.html** — Interactive viewer for whitebox data visualization

---

# ⚙️ Requirements

- Android emulator (x86_64 recommended)
- adb access
- gdbserver available on device/emulator
- GDB with Python support on host
- IDA Pro or another disassembler with rebase support

---

# 🛠️ Debugging — Loading the Native Library in GDB

To analyze the protected native layer, you must attach early enough to intercept the library initialization before the protection logic triggers.

---

## 1️⃣ Start GDB Server (Emulator)

Attach `gdbserver` to the Zygote process to prepare for forked app debugging:

```bash
./gdbserver :1234 --attach [PID_ZYGOTE]
```

---

## 2️⃣ Initialize GDB (Host Machine)

Run the automated loader script:

```bash
gdb -x scripts/load_library.py
```

This script:

- connects to gdbserver
- installs early breakpoints
- waits for native library load

---

## 3️⃣ Trigger Target Activity

When GDB is waiting at the breakpoint, launch the activity:

```bash
adb shell am start -n re.pwnme/.MainActivity
```

---

## 4️⃣ Rebase and Sync Disassembly

When GDB prints the library load message:

- run `continue`
- if it stops again, Then obtain the library base address:

```bash
(gdb) vmmap libnative-lib.so
```

Copy the **base address**.

In IDA Pro (or your disassembler):

```
Edit → Segments → Rebase Program
```

Enter the copied base address to synchronize static and runtime offsets.

---

# 🔍 Syscall Tracing Workflow

Tracing syscalls helps observe protection behavior and sensitive runtime operations.

---

## 1️⃣ Locate Syscall Instructions

In your rebased disassembler:

- search for syscall instructions inside `libnative-lib.so`
- record their addresses

---

## 2️⃣ Update Tracing Script

Edit:

```
scripts/syscall_trace.py
```

Insert the syscall addresses you identified.

---

## 3️⃣ Run the Trace

Inside GDB:

```bash
(gdb) source scripts/syscall_trace.py
(gdb) continue
```

The tracer will:

- set syscall breakpoints
- log hits automatically
- export a trace file

---

## 4️⃣ Visualize Execution Flow

Open:

```
scripts/gdb_trace_viewer.html
```

Load the generated trace `.txt` file to explore the interactive execution flow.

---

# 🧪 Native Patching

To patch selected native protections, use:

```bash
python3 scripts/libnative_patcher.py
```

This helper applies predefined binary patches to simplify runtime analysis.

---

# 🔐 Whitebox Cryptography Analysis

For analyzing whitebox cryptographic implementations found in the native layer, this toolkit provides three specialized tools:

## Quick Start

Use the automated script for a complete analysis workflow:

```bash
./scripts/wb_quick_start.sh wb_data.bin
```

This will automatically extract tables, perform analysis, and prepare visualization-ready outputs.

## Manual Workflow

### 1️⃣ Extract Whitebox Data Tables

First, dump the `.data` section from the native library using GDB or other memory dump tools:

```bash
# Example: In GDB, after library is loaded
(gdb) dump binary memory wb_data.bin <start_address> <end_address>
```

Then extract and analyze the cryptographic tables:

```bash
python3 scripts/wb_data_extractor.py wb_data.bin -o wb_tables.json
```

This script will:
- Detect AES S-boxes and T-boxes
- Identify XOR and lookup tables
- Calculate entropy and uniqueness metrics
- Locate potential key schedule material

## 2️⃣ Perform Cryptographic Analysis

Analyze the extracted tables to identify attack vectors:

```bash
python3 scripts/wb_analyzer.py wb_tables.json -o wb_analysis.json
```

The analyzer performs:
- Differential analysis on S-box implementations
- Table relationship mapping
- Key recovery attack attempts
- Entropy distribution analysis
- Generates specific attack recommendations

## 3️⃣ Visualize and Explore Data

Open the interactive viewer in your browser to explore the whitebox data:

```bash
firefox scripts/wb_viewer.html
# or
open scripts/wb_viewer.html  # macOS
```

Features:
- Interactive table browsing
- Entropy visualization
- Type-specific analysis insights
- Export individual tables
- Visual representation of table relationships

## 📖 Detailed Documentation

For a complete guide with examples and troubleshooting, see [WHITEBOX_GUIDE.md](WHITEBOX_GUIDE.md)

---

# 🧪 Notes

- Target architecture: **x86_64**
- JNI methods are registered dynamically (no exported Java_* symbols)
- Protections are bypassed via debugger control and runtime patching
- Methodology is reusable for similar protected native libraries
- Designed for security research and training use

---

# 🎓 Educational Purpose

This project is intended for:

- reverse engineering practice
- mobile app security research
- native protection analysis
- CTF-style challenge solving

---

Happy analyzing and reversing.
