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
    └── syscall_trace.py
```

---

# 🧰 Scripts Description

- **load_library.py** — GDB helper to catch and control native library loading
- **syscall_trace.py** — Breakpoint-based syscall tracer
- **libnative_patcher.py** — Native protection patch helper
- **gdb_trace_viewer.html** — HTML viewer for syscall trace visualization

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
